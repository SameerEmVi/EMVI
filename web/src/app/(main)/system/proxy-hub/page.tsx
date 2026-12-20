"use client";

import * as React from "react";

import { PlusIcon, RefreshCwIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  ProxyCandidate,
  ProxyEgressState,
  ProxyEgressStatus,
  ProxyHealthCheck,
  ProxyHealthOverview,
  ProxyPoolEntry,
  ProxySource,
  ProxyStatus,
} from "@/lib/types";

const STATUS_VARIANT: Record<ProxyStatus, "default" | "secondary" | "destructive" | "outline"> = {
  healthy: "default",
  pending: "outline",
  validating: "secondary",
  unhealthy: "destructive",
  stale: "secondary",
  quarantined: "destructive",
  disabled: "outline",
};

const ALL_STATUSES: ProxyStatus[] = [
  "pending",
  "validating",
  "healthy",
  "unhealthy",
  "stale",
  "quarantined",
  "disabled",
];

function fmtTime(s: string | null): string {
  if (!s) return "—";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(intlLocale);
}

function StatusBadge({ status }: { status: ProxyStatus }) {
  return (
    <Badge variant={STATUS_VARIANT[status]} className="font-normal capitalize">
      {status}
    </Badge>
  );
}

export default function ProxyHubPage() {
  const [overview, setOverview] = React.useState<ProxyHealthOverview | null>(null);
  const [candidates, setCandidates] = React.useState<ProxyCandidate[]>([]);
  const [filter, setFilter] = React.useState<{ status: string; scheme: string; search: string }>({
    status: "",
    scheme: "",
    search: "",
  });
  const [loadingInv, setLoadingInv] = React.useState(false);
  const [busy, setBusy] = React.useState<Record<number, boolean>>({});

  // Egress pool (promoted proxies; one may be the active global egress proxy)
  const [pool, setPool] = React.useState<ProxyPoolEntry[]>([]);

  // Candidate detail dialog
  const [detail, setDetail] = React.useState<{ candidate: ProxyCandidate; checks: ProxyHealthCheck[] } | null>(null);
  const [promoteActivate, setPromoteActivate] = React.useState(false);

  // Import dialog
  const [importOpen, setImportOpen] = React.useState(false);
  const [importText, setImportText] = React.useState("");
  const [importScheme, setImportScheme] = React.useState("http");

  // Add-source form
  const [srcForm, setSrcForm] = React.useState({ name: "", url: "", kind: "custom", refreshMin: "30" });

  const loadOverview = React.useCallback(() => {
    api
      .proxyHealth()
      .then(setOverview)
      .catch((e) => console.error("Failed to load proxy overview:", e));
  }, []);

  const loadInventory = React.useCallback(() => {
    setLoadingInv(true);
    api
      .proxyInventory({ status: filter.status, scheme: filter.scheme, search: filter.search, limit: 500 })
      .then(setCandidates)
      .catch((e) => toast.error(t("Failed to load inventory: {error}", { error: (e as Error).message })))
      .finally(() => setLoadingInv(false));
  }, [filter.status, filter.scheme, filter.search]);

  const loadPool = React.useCallback(() => {
    api
      .proxyPool()
      .then(setPool)
      .catch((e) => console.error("Failed to load egress pool:", e));
  }, []);

  React.useEffect(() => {
    loadOverview();
  }, [loadOverview]);
  React.useEffect(() => {
    loadInventory();
  }, [loadInventory]);
  React.useEffect(() => {
    loadPool();
  }, [loadPool]);

  const sources = overview?.sources ?? [];

  function setBusyFor(id: number, v: boolean) {
    setBusy((b) => ({ ...b, [id]: v }));
  }

  async function validate(c: ProxyCandidate) {
    setBusyFor(c.id, true);
    try {
      const updated = await api.validateProxy(c.id);
      setCandidates((cs) => cs.map((x) => (x.id === c.id ? updated : x)));
      toast.success(
        updated.status === "healthy"
          ? t("Healthy · {ms} ms", { ms: updated.latency_ms ?? 0 })
          : t("Result: {status}", { status: updated.status }),
      );
      loadOverview();
    } catch (e) {
      toast.error(t("Validation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusyFor(c.id, false);
    }
  }

  async function toggleCandidate(c: ProxyCandidate) {
    setBusyFor(c.id, true);
    try {
      const res = c.status === "disabled" ? await api.enableProxy(c.id) : await api.disableProxy(c.id);
      setCandidates((cs) => cs.map((x) => (x.id === c.id ? { ...x, status: res.status as ProxyStatus } : x)));
      loadOverview();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusyFor(c.id, false);
    }
  }

  async function promote(c: ProxyCandidate, activate: boolean) {
    setBusyFor(c.id, true);
    try {
      const res = await api.promoteProxy(c.id, { activate });
      if (res.activate_error) {
        toast.warning(t("Added to the egress pool but not activated: {error}", { error: res.activate_error }));
      } else if (activate) {
        toast.success(t("Promoted and activated as the global egress proxy"));
      } else {
        toast.success(t("Added to the egress proxy pool (not active)"));
      }
      loadPool();
      loadOverview();
    } catch (e) {
      toast.error(t("Promote failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusyFor(c.id, false);
    }
  }

  async function activatePoolEntry(e: ProxyPoolEntry) {
    setBusyFor(e.id, true);
    try {
      await api.activateProxyPoolEntry(e.id);
      toast.success(t("Activated as the global egress proxy"));
      loadPool();
      loadOverview();
    } catch (err) {
      toast.error(t("Activation failed: {error}", { error: (err as Error).message }));
    } finally {
      setBusyFor(e.id, false);
    }
  }

  async function togglePoolEntry(e: ProxyPoolEntry) {
    setBusyFor(e.id, true);
    try {
      await api.setProxyPoolEnabled(e.id, !e.enabled);
      loadPool();
    } catch (err) {
      toast.error(t("Operation failed: {error}", { error: (err as Error).message }));
    } finally {
      setBusyFor(e.id, false);
    }
  }

  async function deletePoolEntry(e: ProxyPoolEntry) {
    setBusyFor(e.id, true);
    try {
      await api.deleteProxyPoolEntry(e.id);
      toast.success(t("Removed from the egress pool"));
      loadPool();
      loadOverview();
    } catch (err) {
      toast.error(t("Delete failed: {error}", { error: (err as Error).message }));
    } finally {
      setBusyFor(e.id, false);
    }
  }

  async function openDetail(c: ProxyCandidate) {
    try {
      const d = await api.proxyCandidate(c.id);
      setDetail({ candidate: d.candidate, checks: d.health_checks });
    } catch (e) {
      toast.error(t("Failed to load details: {error}", { error: (e as Error).message }));
    }
  }

  async function doImport() {
    try {
      const res = await api.importProxies({ text: importText, scheme: importScheme });
      toast.success(
        t("Imported {imported} (parsed {parsed}, rejected {rejected})", {
          imported: res.imported,
          parsed: res.parsed,
          rejected: res.rejected,
        }),
      );
      setImportOpen(false);
      setImportText("");
      loadInventory();
      loadOverview();
    } catch (e) {
      toast.error(t("Import failed: {error}", { error: (e as Error).message }));
    }
  }

  async function addSource() {
    if (!srcForm.name.trim() || !srcForm.url.trim()) {
      toast.error(t("Name and URL are required"));
      return;
    }
    try {
      await api.createProxySource({
        name: srcForm.name.trim(),
        url: srcForm.url.trim(),
        kind: srcForm.kind,
        refresh_seconds: Math.max(60, Number(srcForm.refreshMin) * 60 || 1800),
      });
      toast.success(t("Source added"));
      setSrcForm({ name: "", url: "", kind: "custom", refreshMin: "30" });
      loadOverview();
    } catch (e) {
      toast.error(t("Add source failed: {error}", { error: (e as Error).message }));
    }
  }

  async function refreshSource(s: ProxySource) {
    try {
      const res = await api.refreshProxySource(s.id);
      if (!res.ok) {
        toast.error(t("Fetch failed: {error}", { error: res.error ?? "unknown" }));
      } else if (res.not_modified) {
        toast.success(t("Unchanged since last fetch"));
      } else {
        toast.success(
          t("Imported {imported} new (parsed {parsed})", { imported: res.imported ?? 0, parsed: res.parsed ?? 0 }),
        );
      }
      loadOverview();
      loadInventory();
    } catch (e) {
      toast.error(t("Fetch failed: {error}", { error: (e as Error).message }));
    }
  }

  async function toggleSource(s: ProxySource) {
    try {
      await api.setProxySourceEnabled(s.id, !s.enabled);
      loadOverview();
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  async function removeSource(s: ProxySource) {
    try {
      await api.deleteProxySource(s.id);
      toast.success(t("Deleted: {name}", { name: s.name }));
      loadOverview();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  }

  const stats = overview?.by_status;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("Proxy Hub")}</h1>
        <p className="text-muted-foreground text-sm">{t("Discover, validate and inventory public proxy endpoints")}</p>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
        <ShieldAlertIcon className="mt-0.5 size-4 shrink-0 text-amber-600" />
        <p className="text-muted-foreground">
          {t(
            "Public proxies are untrusted. A healthy proxy is reachable and speaks its protocol — it is not approved to route an engagement. Routing stays gated by operator assignment and engagement scope. Validation connects directly (never through EMVI's egress proxy) and is blocked from private/internal addresses.",
          )}
        </p>
      </div>

      <Tabs defaultValue="overview" className="flex min-h-0 flex-1 flex-col">
        <TabsList>
          <TabsTrigger value="overview">{t("Overview")}</TabsTrigger>
          <TabsTrigger value="inventory">
            {t("Inventory")} {overview ? `(${overview.total})` : ""}
          </TabsTrigger>
          <TabsTrigger value="pool">
            {t("Egress Pool")} ({pool.length})
          </TabsTrigger>
          <TabsTrigger value="sources">
            {t("Sources")} ({sources.length})
          </TabsTrigger>
        </TabsList>

        {/* --- Overview --- */}
        <TabsContent value="overview" className="flex flex-col gap-4">
          <ActiveEgressCard eg={overview?.active_egress} />
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
            <StatCard label={t("Total")} value={overview?.total ?? 0} />
            <StatCard label={t("Healthy")} value={stats?.healthy ?? 0} tone="good" />
            <StatCard label={t("Unhealthy")} value={stats?.unhealthy ?? 0} tone="bad" />
            <StatCard label={t("Pending")} value={stats?.pending ?? 0} />
            <StatCard label={t("Validating")} value={stats?.validating ?? 0} />
            <StatCard label={t("Stale")} value={stats?.stale ?? 0} />
            <StatCard label={t("Quarantined")} value={stats?.quarantined ?? 0} tone="bad" />
            <StatCard label={t("Disabled")} value={stats?.disabled ?? 0} />
          </div>
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("Sources")}</CardTitle>
            </CardHeader>
            <CardContent>
              {sources.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("No sources configured yet.")}</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Name")}</TableHead>
                      <TableHead>{t("Last fetch")}</TableHead>
                      <TableHead>{t("Status")}</TableHead>
                      <TableHead className="text-right">{t("Imported")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sources.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell className="font-medium">{s.name}</TableCell>
                        <TableCell className="text-muted-foreground">{fmtTime(s.last_fetch_at)}</TableCell>
                        <TableCell>
                          {s.last_fetch_ok === false ? (
                            <Badge variant="destructive" className="font-normal" title={s.last_fetch_err}>
                              {t("failed")}
                            </Badge>
                          ) : s.last_fetch_ok === true ? (
                            <Badge variant="secondary" className="font-normal">
                              {t("ok")}
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="text-muted-foreground font-normal">
                              {t("never")}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{s.last_import_count}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* --- Inventory --- */}
        <TabsContent value="inventory" className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="grid gap-1">
              <Label className="text-xs">{t("Status")}</Label>
              <NativeSelect
                value={filter.status}
                onChange={(e) => setFilter((f) => ({ ...f, status: e.target.value }))}
              >
                <NativeSelectOption value="">{t("All")}</NativeSelectOption>
                {ALL_STATUSES.map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {s}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            <div className="grid gap-1">
              <Label className="text-xs">{t("Protocol")}</Label>
              <NativeSelect
                value={filter.scheme}
                onChange={(e) => setFilter((f) => ({ ...f, scheme: e.target.value }))}
              >
                <NativeSelectOption value="">{t("All")}</NativeSelectOption>
                {["http", "https", "socks4", "socks5"].map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {s}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            <div className="grid flex-1 gap-1">
              <Label className="text-xs">{t("Search host")}</Label>
              <Input
                placeholder="1.2.3.4"
                value={filter.search}
                onChange={(e) => setFilter((f) => ({ ...f, search: e.target.value }))}
              />
            </div>
            <Button variant="outline" onClick={loadInventory} disabled={loadingInv}>
              <RefreshCwIcon className={loadingInv ? "animate-spin" : ""} /> {t("Refresh")}
            </Button>
            <Dialog open={importOpen} onOpenChange={setImportOpen}>
              <DialogTrigger asChild>
                <Button>
                  <PlusIcon /> {t("Import")}
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>{t("Import proxies")}</DialogTitle>
                  <DialogDescription>
                    {t("One endpoint per line: scheme://host:port, or host:port using the default protocol.")}
                  </DialogDescription>
                </DialogHeader>
                <div className="grid gap-3">
                  <div className="grid gap-1">
                    <Label className="text-xs">{t("Default protocol")}</Label>
                    <NativeSelect value={importScheme} onChange={(e) => setImportScheme(e.target.value)}>
                      {["http", "https", "socks4", "socks5"].map((s) => (
                        <NativeSelectOption key={s} value={s}>
                          {s}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                  </div>
                  <Textarea
                    className="h-48 font-mono text-xs"
                    placeholder={"http://1.2.3.4:8080\nsocks5://5.6.7.8:1080"}
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                  />
                  <Button onClick={doImport} disabled={!importText.trim()}>
                    {t("Import")}
                  </Button>
                </div>
              </DialogContent>
            </Dialog>
          </div>

          <div className="min-h-0 flex-1 overflow-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Endpoint")}</TableHead>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead className="text-right">{t("Latency")}</TableHead>
                  <TableHead>{t("Egress IP")}</TableHead>
                  <TableHead>{t("Last checked")}</TableHead>
                  <TableHead className="text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {candidates.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="text-muted-foreground py-8 text-center text-sm">
                      {loadingInv ? t("Loading…") : t("No proxies match.")}
                    </TableCell>
                  </TableRow>
                ) : (
                  candidates.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell>
                        <button
                          type="button"
                          className="hover:underline"
                          onClick={() => openDetail(c)}
                          title={c.failure_reason || undefined}
                        >
                          <code className="font-mono text-xs">
                            {c.scheme}://{c.host}:{c.port}
                          </code>
                        </button>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={c.status} />
                      </TableCell>
                      <TableCell className="text-right tabular-nums">
                        {c.latency_ms != null ? `${c.latency_ms} ms` : "—"}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{c.observed_egress_ip || "—"}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmtTime(c.last_checked_at)}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy[c.id] || c.status === "quarantined"}
                            onClick={() => validate(c)}
                          >
                            {t("Validate")}
                          </Button>
                          {c.status === "healthy" && c.scheme !== "socks4" && (
                            <Button size="sm" variant="outline" disabled={busy[c.id]} onClick={() => promote(c, false)}>
                              {t("Promote")}
                            </Button>
                          )}
                          <Button size="sm" variant="ghost" disabled={busy[c.id]} onClick={() => toggleCandidate(c)}>
                            {c.status === "disabled" ? t("Enable") : t("Disable")}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        {/* --- Egress Pool --- */}
        <TabsContent value="pool" className="flex flex-col gap-4">
          <ActiveEgressCard eg={overview?.active_egress} />
          <p className="text-muted-foreground text-sm">
            {t(
              "Proxies you promote land here. Activate one to make it the global egress proxy; the guard then probes it every ~60s and fails over (or halts fail-closed) if it dies. Addresses are masked.",
            )}
          </p>
          <div className="overflow-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Label")}</TableHead>
                  <TableHead>{t("Address")}</TableHead>
                  <TableHead>{t("Active")}</TableHead>
                  <TableHead>{t("Enabled")}</TableHead>
                  <TableHead>{t("Last check")}</TableHead>
                  <TableHead className="text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pool.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="text-muted-foreground py-8 text-center text-sm">
                      {t("No proxies promoted yet. Promote a healthy one from Inventory.")}
                    </TableCell>
                  </TableRow>
                ) : (
                  pool.map((e) => (
                    <TableRow key={e.id}>
                      <TableCell className="font-medium">{e.label}</TableCell>
                      <TableCell className="text-muted-foreground font-mono text-xs">{e.address}</TableCell>
                      <TableCell>
                        {e.active ? (
                          <Badge variant="default" className="font-normal">
                            {t("Active")}
                          </Badge>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={e.enabled}
                          disabled={busy[e.id] || e.active}
                          onCheckedChange={() => togglePoolEntry(e)}
                        />
                      </TableCell>
                      <TableCell className="text-xs">
                        {e.last_check_ok == null ? (
                          <span className="text-muted-foreground">{t("never")}</span>
                        ) : (
                          <span className={e.last_check_ok ? "text-emerald-600" : "text-destructive"}>
                            {e.last_check_ok ? t("ok") : t("fail")}
                            {e.egress_ip ? ` · ${e.egress_ip}` : ""}
                            {e.last_check_at ? ` · ${fmtTime(e.last_check_at)}` : ""}
                          </span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busy[e.id] || e.active || !e.enabled}
                            onClick={() => activatePoolEntry(e)}
                          >
                            {t("Activate")}
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={busy[e.id] || e.active}
                            onClick={() => deletePoolEntry(e)}
                          >
                            {t("Delete")}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        {/* --- Sources --- */}
        <TabsContent value="sources" className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("Add a source")}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="grid gap-1">
                <Label className="text-xs">{t("Name")}</Label>
                <Input value={srcForm.name} onChange={(e) => setSrcForm((f) => ({ ...f, name: e.target.value }))} />
              </div>
              <div className="grid gap-1 lg:col-span-2">
                <Label className="text-xs">{t("List URL (http/https)")}</Label>
                <Input
                  className="font-mono"
                  placeholder="https://example.com/proxies.txt"
                  value={srcForm.url}
                  onChange={(e) => setSrcForm((f) => ({ ...f, url: e.target.value }))}
                />
              </div>
              <div className="grid gap-1">
                <Label className="text-xs">{t("Refresh (minutes)")}</Label>
                <Input
                  type="number"
                  min={1}
                  value={srcForm.refreshMin}
                  onChange={(e) => setSrcForm((f) => ({ ...f, refreshMin: e.target.value }))}
                />
              </div>
              <div>
                <Button onClick={addSource}>
                  <PlusIcon /> {t("Add source")}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("Configured sources")}</CardTitle>
            </CardHeader>
            <CardContent>
              {sources.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("No sources configured yet.")}</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Name")}</TableHead>
                      <TableHead>{t("URL")}</TableHead>
                      <TableHead>{t("Enabled")}</TableHead>
                      <TableHead>{t("Last fetch")}</TableHead>
                      <TableHead className="text-right">{t("Actions")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {sources.map((s) => (
                      <TableRow key={s.id}>
                        <TableCell className="font-medium">
                          {s.name}
                          <Badge variant="outline" className="ml-2 font-normal lowercase" lang="en">
                            {s.kind}
                          </Badge>
                        </TableCell>
                        <TableCell
                          className="text-muted-foreground max-w-[260px] truncate font-mono text-xs"
                          title={s.url}
                        >
                          {s.url}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={s.enabled}
                            onCheckedChange={() => toggleSource(s)}
                            aria-label={t("Enabled")}
                          />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">
                          {fmtTime(s.last_fetch_at)}
                          {s.last_fetch_ok === false && s.last_fetch_err ? (
                            <span className="text-destructive block">{s.last_fetch_err}</span>
                          ) : null}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            <Button size="sm" variant="outline" onClick={() => refreshSource(s)}>
                              <RefreshCwIcon /> {t("Refresh")}
                            </Button>
                            <Button
                              size="icon"
                              variant="outline"
                              aria-label={t("Delete")}
                              onClick={() => removeSource(s)}
                            >
                              <Trash2Icon className="text-destructive" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Candidate detail dialog */}
      <Dialog open={detail !== null} onOpenChange={(o) => !o && setDetail(null)}>
        <DialogContent className="max-w-2xl">
          {detail && (
            <>
              <DialogHeader>
                <DialogTitle className="font-mono text-base">
                  {detail.candidate.scheme}://{detail.candidate.host}:{detail.candidate.port}
                </DialogTitle>
                <DialogDescription>
                  {t("{checks} checks · {fails} failures", {
                    checks: detail.candidate.check_count,
                    fails: detail.candidate.fail_count,
                  })}
                </DialogDescription>
              </DialogHeader>
              <div className="mb-2 flex flex-wrap items-center gap-2 text-sm">
                <StatusBadge status={detail.candidate.status} />
                {detail.candidate.latency_ms != null && (
                  <span className="text-muted-foreground">{detail.candidate.latency_ms} ms</span>
                )}
                {detail.candidate.observed_egress_ip && (
                  <span className="text-muted-foreground font-mono text-xs">
                    {t("egress")} {detail.candidate.observed_egress_ip}
                  </span>
                )}
                {detail.candidate.failure_reason && (
                  <span className="text-destructive text-xs">{detail.candidate.failure_reason}</span>
                )}
              </div>
              {detail.candidate.status === "healthy" && detail.candidate.scheme !== "socks4" && (
                <div className="bg-muted/30 mb-3 flex flex-wrap items-center gap-3 rounded-md border p-3">
                  <div className="flex flex-1 flex-col">
                    <span className="text-sm font-medium">{t("Promote to egress pool")}</span>
                    <span className="text-muted-foreground text-xs">
                      {t(
                        "Copies this proxy into the global egress proxy pool. Promotion is the operator approval to route traffic through it.",
                      )}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <Switch checked={promoteActivate} onCheckedChange={setPromoteActivate} />
                    <span>{t("Activate now")}</span>
                  </div>
                  <Button
                    size="sm"
                    disabled={busy[detail.candidate.id]}
                    onClick={() => promote(detail.candidate, promoteActivate)}
                  >
                    {t("Promote")}
                  </Button>
                </div>
              )}
              <div className="max-h-80 overflow-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Time")}</TableHead>
                      <TableHead>{t("Result")}</TableHead>
                      <TableHead className="text-right">{t("Latency")}</TableHead>
                      <TableHead>{t("Detail")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {detail.checks.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="text-muted-foreground py-6 text-center text-sm">
                          {t("No checks recorded yet.")}
                        </TableCell>
                      </TableRow>
                    ) : (
                      detail.checks.map((h) => (
                        <TableRow key={h.id}>
                          <TableCell className="text-muted-foreground text-xs">{fmtTime(h.checked_at)}</TableCell>
                          <TableCell>
                            <Badge variant={h.ok ? "default" : "destructive"} className="font-normal">
                              {h.ok ? t("ok") : t("fail")}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {h.latency_ms != null ? `${h.latency_ms} ms` : "—"}
                          </TableCell>
                          <TableCell className="text-muted-foreground text-xs">
                            {h.ok ? h.egress_ip : h.failure_reason}
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

function ActiveEgressCard({ eg }: { eg?: ProxyEgressStatus }) {
  if (!eg) return null;
  const map: Record<ProxyEgressState, { label: string; cls: string; dot: string }> = {
    healthy: { label: t("Healthy"), cls: "border-emerald-500/40 bg-emerald-500/10", dot: "bg-emerald-500" },
    degraded: { label: t("Degraded"), cls: "border-amber-500/40 bg-amber-500/10", dot: "bg-amber-500" },
    halted: { label: t("Halted"), cls: "border-red-500/50 bg-red-500/10", dot: "bg-red-500" },
    unmanaged: { label: t("Not guarded"), cls: "border-border bg-muted/30", dot: "bg-muted-foreground" },
    none: { label: t("Direct (no proxy)"), cls: "border-border bg-muted/30", dot: "bg-muted-foreground" },
  };
  const m = map[eg.state] ?? map.none;
  return (
    <div className={`flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border p-3 text-sm ${m.cls}`}>
      <div className="flex items-center gap-2 font-medium">
        <span className={`inline-block size-2 rounded-full ${m.dot}`} />
        {t("Active egress proxy")}: {m.label}
      </div>
      {eg.label && <span className="text-muted-foreground font-mono text-xs">{eg.label}</span>}
      {eg.state === "healthy" && eg.egress_ip && (
        <span className="text-muted-foreground font-mono text-xs">
          {t("egress")} {eg.egress_ip}
          {eg.latency_ms ? ` · ${eg.latency_ms} ms` : ""}
        </span>
      )}
      {eg.state === "degraded" && (
        <span className="text-muted-foreground text-xs">
          {t("{streak} failed probe(s)", { streak: eg.fail_streak })}
        </span>
      )}
      {eg.message && (eg.state === "halted" || eg.state === "unmanaged" || eg.state === "none") && (
        <span className="text-muted-foreground text-xs">{eg.message}</span>
      )}
      {eg.last_checked_at && (
        <span className="text-muted-foreground ml-auto text-xs">
          {t("Last checked")} {fmtTime(eg.last_checked_at)}
        </span>
      )}
    </div>
  );
}

function StatCard({ label, value, tone }: { label: string; value: number; tone?: "good" | "bad" }) {
  const color = tone === "good" ? "text-emerald-600" : tone === "bad" ? "text-destructive" : "text-foreground";
  return (
    <Card className="gap-1 py-4">
      <CardContent className="px-4">
        <div className={`text-2xl font-semibold tabular-nums ${color}`}>{value}</div>
        <div className="text-muted-foreground text-xs">{label}</div>
      </CardContent>
    </Card>
  );
}
