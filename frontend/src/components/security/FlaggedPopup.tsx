import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, ShieldAlert, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import type { Alert } from "../../api/types";
import { toast } from "../../lib/toast";

/**
 * Pops up on every page when a NEW phishing-side alert arrives (decision C, 2026-12-05):
 * - flagged, not blocked  -> Block / Not a threat / Later
 * - blocked automatically -> what and why, with Unblock
 * - blocked site or email attempt -> a short notice
 * Alerts that existed before the page opened do not pop up.
 */
export function FlaggedPopup() {
  const client = useQueryClient();
  const alerts = useQuery({
    queryKey: ["popup-alerts"],
    queryFn: () => api.listAlerts({ source: "phishing", status: "new", size: 10 }),
    refetchInterval: 4000,
    retry: false,
  });
  const seen = useRef<Set<number> | null>(null);
  const [queue, setQueue] = useState<Alert[]>([]);

  useEffect(() => {
    const items = alerts.data?.items;
    if (!items) return;
    if (seen.current === null) {
      seen.current = new Set(items.map((a) => a.id)); // old alerts: no popup
      return;
    }
    const fresh = items.filter((a) => !seen.current!.has(a.id));
    if (fresh.length) {
      fresh.forEach((a) => seen.current!.add(a.id));
      setQueue((q) => [...q, ...fresh.reverse()]);
    }
  }, [alerts.data]);

  const current = queue[0];
  const next = () => setQueue((q) => q.slice(1));
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ["blocklist"] });
    void client.invalidateQueries({ queryKey: ["security"] });
  };

  const evidence = (current?.evidence ?? {}) as Record<string, unknown>;
  const host = (evidence.hostname as string | undefined) ?? (evidence.blocked as string | undefined) ?? "";
  const autoBlocked = evidence.auto_blocked as string | undefined;
  const blockedItemId = evidence.blocked_item_id as number | undefined;
  const isAttempt = current?.alert_type === "blocked_site" || current?.alert_type === "blocked_email";

  const block = useMutation({
    mutationFn: () => api.addBlocked("site", host, current?.title ?? "Flagged by Threatifier", "popup"),
    onSuccess: (r) => {
      refresh();
      if (r.warning) toast.error(r.warning);
      else toast.success(`${r.item.value} is now blocked.`);
      next();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const unblock = useMutation({
    mutationFn: () => api.removeBlocked(blockedItemId as number),
    onSuccess: () => {
      refresh();
      toast.success(`${autoBlocked} unblocked. It will not be blocked automatically again.`);
      next();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const notThreat = useMutation({
    mutationFn: () => api.setAlertStatus(current!.id, "false_positive"),
    onSuccess: () => {
      refresh();
      next();
    },
    onError: (e: Error) => toast.error(e.message),
  });

  if (!current) return null;
  const busy = block.isPending || unblock.isPending || notThreat.isPending;

  return (
    <div role="alertdialog" aria-labelledby="flag-title" className="fixed bottom-6 right-6 z-50 w-[26rem] max-w-[calc(100vw-3rem)] rounded-xl border border-red-500 bg-slate-900 p-4 shadow-2xl">
      <div className="flex items-start gap-3">
        {autoBlocked || isAttempt ? <Ban className="mt-0.5 h-6 w-6 shrink-0 text-brand-red" aria-hidden /> : <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-amber-300" aria-hidden />}
        <div className="min-w-0 flex-1">
          <p id="flag-title" className="font-semibold text-white">
            {autoBlocked ? "Blocked automatically" : isAttempt ? "Blocked item reached" : "Suspicious site flagged"}
          </p>
          <p className="mt-1 break-all font-mono text-sm text-slate-200">{autoBlocked ?? host}</p>
          <p className="mt-1 text-xs text-slate-400">{current.explanation[current.explanation.length - 1] ?? current.title}</p>
        </div>
        <button type="button" onClick={next} className="text-slate-500 hover:text-slate-200" aria-label="Close">
          <X className="h-4 w-4" />
        </button>
      </div>
      <div className="mt-3 flex flex-wrap justify-end gap-2">
        {autoBlocked ? (
          <>
            {blockedItemId !== undefined && (
              <button type="button" disabled={busy} onClick={() => unblock.mutate()} className="rounded-lg border border-slate-600 px-3 py-1.5 text-sm text-slate-200">
                Unblock
              </button>
            )}
            <button type="button" onClick={next} className="rounded-lg bg-slate-700 px-3 py-1.5 text-sm font-semibold text-white">
              OK
            </button>
          </>
        ) : isAttempt ? (
          <Link to="/blocked" onClick={next} className="rounded-lg bg-slate-700 px-3 py-1.5 text-sm font-semibold text-white">
            View blocked
          </Link>
        ) : (
          <>
            <button type="button" onClick={next} className="rounded-lg px-3 py-1.5 text-sm text-slate-400 hover:text-slate-200">
              Later
            </button>
            <button type="button" disabled={busy} onClick={() => notThreat.mutate()} className="rounded-lg border border-slate-600 px-3 py-1.5 text-sm text-slate-200">
              Not a threat
            </button>
            <button type="button" disabled={busy || !host} onClick={() => block.mutate()} className="rounded-lg bg-brand-red px-3 py-1.5 text-sm font-semibold text-white">
              Block {host}
            </button>
          </>
        )}
      </div>
      {queue.length > 1 && <p className="mt-2 text-right text-xs text-slate-500">{queue.length - 1} more</p>}
    </div>
  );
}
