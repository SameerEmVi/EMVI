"use client";

import { useEffect, useRef, useState } from "react";

import { ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { pendingScopeApprovals, type ScopeApproval } from "@/lib/scope-approval";
import type { TaskScopeRow } from "@/lib/types";

// Agent-added scope rows only cover the task until an operator promotes them;
// without this banner the worker just 403s.
export function ScopeApprovalBanner({ taskId }: { taskId: string }) {
  const [rows, setRows] = useState<TaskScopeRow[] | null>(null);
  const [autoGrant, setAutoGrant] = useState(false);
  const [busy, setBusy] = useState(false);
  const loadedTaskID = useRef<string | null>(null);

  useEffect(() => {
    let live = true;
    if (loadedTaskID.current !== taskId) {
      loadedTaskID.current = taskId;
      setRows(null);
    }
    const load = () => {
      api
        .taskScope(taskId)
        .then((result) => {
          if (!live) return;
          setRows(Array.isArray(result.scope) ? result.scope : []);
          setAutoGrant(result.scope_auto_grant === true);
        })
        // A 503 without an asset store is expected; an unknown list renders nothing.
        .catch(() => {
          if (live) setRows([]);
        });
    };
    void load();
    const stop = setVisibleInterval(load, 15_000);
    return () => {
      live = false;
      stop();
    };
  }, [taskId]);

  const pending = rows ? pendingScopeApprovals(rows, taskId) : [];
  if (!rows || pending.length === 0) return null;

  // Manual approval is off (EMVI_SCOPE_AUTO_GRANT): every in-scope entry already
  // grants worker egress, so the banner is read-only info — no approve/exclude.
  if (autoGrant) {
    return (
      <div
        role="status"
        className="fade-in slide-in-from-top-1 flex shrink-0 animate-in flex-wrap items-center gap-x-2 gap-y-1 border-sky-500/30 border-b bg-sky-500/10 px-4 py-1.5 text-sky-900 text-xs duration-200 dark:text-sky-200"
      >
        <ShieldCheckIcon className="size-3.5 shrink-0" />
        <span className="font-semibold">{t("Task scope")}</span>
        <span>
          {t("Egress is auto-granted for every in-scope entry ({count}); no manual approval is required.", {
            count: pending.length,
          })}
        </span>
        <div className="flex max-h-24 min-w-0 flex-wrap items-center gap-1 overflow-y-auto">
          {pending.map((target) => (
            <span
              key={target.key}
              className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-background/60 px-1.5 py-0.5 font-mono"
            >
              {target.label}
            </span>
          ))}
        </div>
      </div>
    );
  }

  const refresh = () =>
    api.taskScope(taskId).then(
      (result) => setRows(Array.isArray(result.scope) ? result.scope : []),
      () => undefined,
    );

  const approve = async (targets: ScopeApproval[]) => {
    setBusy(true);
    try {
      for (const target of targets) await api.addTaskScope(taskId, target.kind, target.value);
      toast.success(t("Scope approved. Worker egress opens on the task's next command."));
    } catch {
      toast.error(t("Failed to approve scope."));
    } finally {
      // Approve all can fail part way; always show what the server now holds, and a
      // failed refresh must not turn a successful approval into an error toast.
      await refresh();
      setBusy(false);
    }
  };

  // Exclude: hide a pending entry from the banner without approving it. It stays
  // unapproved (egress still denied), so this only stops the prompt — the agent
  // re-adding the same coverage will not resurrect it.
  const dismiss = async (targets: ScopeApproval[]) => {
    setBusy(true);
    try {
      for (const target of targets) await api.dismissTaskScope(taskId, target.kind, target.value);
      toast.success(t("Scope entry excluded. It stays unapproved and grants no egress."));
    } catch {
      toast.error(t("Failed to exclude scope entry."));
    } finally {
      await refresh();
      setBusy(false);
    }
  };

  return (
    <div
      role="alert"
      className="fade-in slide-in-from-top-1 flex shrink-0 animate-in flex-wrap items-center gap-x-2 gap-y-1 border-amber-500/40 border-b bg-amber-500/10 px-4 py-1.5 text-amber-900 text-xs duration-200 dark:text-amber-200"
    >
      <ShieldAlertIcon className="size-3.5 shrink-0" />
      <span className="font-semibold">{t("Scope approval needed")}</span>
      <span>
        {t(
          "Unapproved scope entries: {count}. Worker egress is deny-by-default, and an unapproved entry grants nothing until an operator approves it.",
          { count: pending.length },
        )}
      </span>
      <div className="flex max-h-24 min-w-0 flex-wrap items-center gap-1 overflow-y-auto">
        {pending.map((target) => (
          <span
            key={target.key}
            className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-background/60 py-0.5 pr-0.5 pl-1.5"
          >
            <span className="font-mono">{target.label}</span>
            <Button
              size="xs"
              variant="outline"
              disabled={busy}
              aria-label={t("Approve {value}", { value: target.label })}
              onClick={() => void approve([target])}
            >
              {t("Approve")}
            </Button>
            <Button
              size="xs"
              variant="ghost"
              disabled={busy}
              className="text-muted-foreground"
              aria-label={t("Exclude {value}", { value: target.label })}
              onClick={() => void dismiss([target])}
            >
              {t("Exclude")}
            </Button>
          </span>
        ))}
      </div>
      {pending.length > 1 && (
        <>
          <Button size="xs" disabled={busy} onClick={() => void approve(pending)}>
            {t("Approve all")}
          </Button>
          <Button size="xs" variant="outline" disabled={busy} onClick={() => void dismiss(pending)}>
            {t("Exclude all")}
          </Button>
        </>
      )}
    </div>
  );
}
