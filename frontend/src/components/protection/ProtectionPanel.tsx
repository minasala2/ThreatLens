import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import type { ProtectionStatus } from "../../api/types";
import { formatDateTime } from "../../lib/format";
import { toast } from "../../lib/toast";

/**
 * Home screen: one button to start or stop protection, and three plain facts about it.
 * Start chooses the adapter and HOME_NET automatically (backend/services/protection.py).
 */
export function ProtectionPanel() {
  const client = useQueryClient();
  const status = useQuery({
    queryKey: ["protection-status"],
    queryFn: api.protectionStatus,
    refetchInterval: 3000,
    retry: false,
  });
  const onDone = (s: ProtectionStatus) => client.setQueryData(["protection-status"], s);
  const onError = (e: Error) => toast.error(e.message);
  const start = useMutation({ mutationFn: api.protectionStart, onSuccess: onDone, onError });
  const stop = useMutation({ mutationFn: api.protectionStop, onSuccess: onDone, onError });

  const s = status.data;
  const busy = start.isPending || stop.isPending;
  const protecting = s?.protecting ?? false;

  return (
    <section className="card space-y-4" aria-labelledby="protection-heading">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 id="protection-heading" className="text-xs font-bold uppercase tracking-[0.2em] text-slate-400">
            Protection
          </h2>
          <p className={`mt-1 text-lg font-semibold ${protecting ? "text-emerald-300" : "text-slate-300"}`}>
            {protecting ? "On: watching this computer's network" : "Off"}
          </p>
        </div>
        <button
          type="button"
          disabled={!s || busy}
          onClick={() => (protecting ? stop.mutate() : start.mutate())}
          className={protecting ? "rounded-lg border border-slate-600 px-5 py-2 font-semibold text-slate-100" : "rounded-lg bg-brand-red px-5 py-2 font-semibold text-white"}
        >
          {busy ? "Please wait..." : protecting ? "Stop protection" : "Start protection"}
        </button>
      </div>

      {status.isError && <p className="text-sm text-red-300">Could not read the protection status: {status.error.message}</p>}

      {s && (
        <dl className="grid gap-3 text-sm sm:grid-cols-3">
          <Fact label="Watching">
            {protecting && s.adapter_name ? `${s.adapter_name}${s.adapter_ip ? ` (${s.adapter_ip})` : ""}` : "Nothing yet"}
          </Fact>
          <Fact label="Websites looked up">{String(websitesSeen(s))}</Fact>
          <Fact label="Last check">{s.live.last_check ? formatDateTime(s.live.last_check) : "Not yet"}</Fact>
        </dl>
      )}

      {s?.dns_error && (
        <p className="text-sm text-amber-300">
          Website watch unavailable: {s.dns_error}.{" "}
          <Link to="/settings" className="underline">Fix in Settings</Link>
        </p>
      )}
      {s?.live.error && (
        <p className="text-sm text-red-300">
          {s.live.error}.{" "}
          <Link to="/settings" className="underline">Fix in Settings</Link>
        </p>
      )}
    </section>
  );
}

/** How many distinct hostnames the website watch has looked at (the "names" counter). */
function websitesSeen(s: ProtectionStatus): number {
  const counts = s.live.dns.counts as Record<string, number>;
  return counts.names ?? 0;
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="rounded-lg bg-slate-950/60 px-3 py-2">
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-1 font-medium text-slate-100">{children}</dd>
    </div>
  );
}
