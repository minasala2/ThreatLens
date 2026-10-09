import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import type { IncidentStatus } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { LiveIndicator, SeverityBadge, StatusBadge, eventSpan, statusLabel } from "../components/security/badges";
import { useIncidents, useRebuildIncidents } from "../hooks/useSecurity";
import { toast } from "../lib/toast";

const STATUSES: IncidentStatus[] = ["open", "investigating", "resolved", "false_positive"];

export function IncidentsPage() {
  const [status, setStatus] = useState<IncidentStatus | "">("");
  const incidents = useIncidents(status || undefined);
  const rebuild = useRebuildIncidents();

  const onRebuild = () =>
    rebuild.mutate(undefined, {
      onSuccess: (r) =>
        toast.success(`Correlation re-run on ${r.alerts_processed} alerts: ${r.incidents} incident(s), ${r.created} new, ${r.removed} removed.`),
      onError: (e) => toast.error(e.message),
    });

  return (
    <div>
      <PageHeader
        title="Incidents"
        description="Alerts that together tell one story about one host."
        help="Rule R1 (possible compromise): a phishing click on a host, then that host's OWN network activity (it is the originator) starting after the click and within the correlation window. Incidents update by themselves when alerts arrive or grow; 'Re-run correlation' rebuilds them from all alerts and keeps your status and notes."
      />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <label className="text-sm">
          <span className="mr-2 text-slate-500 dark:text-slate-400">Status</span>
          <select className="input-field w-44" value={status} onChange={(e) => setStatus(e.target.value as IncidentStatus | "")}>
            <option value="">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>{statusLabel(s)}</option>
            ))}
          </select>
        </label>
        <button type="button" className="btn-secondary" onClick={onRebuild} disabled={rebuild.isPending}>
          <RefreshCw className={`h-4 w-4 ${rebuild.isPending ? "animate-spin" : ""}`} aria-hidden /> Re-run correlation
        </button>
        <span className="ml-auto">
          <LiveIndicator updatedAt={incidents.dataUpdatedAt} isError={incidents.isError} />
        </span>
      </div>

      <div className="card overflow-x-auto">
        {incidents.isPending ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : incidents.isError && !incidents.data ? (
          <p className="text-sm text-red-600">{incidents.error.message}</p>
        ) : incidents.data.items.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            No incidents{status ? ` with status "${statusLabel(status)}"` : ""}. An incident appears when a phishing click on a host is
            followed by that host's own suspicious network activity (scan a URL with a host IP, then analyse traffic from it).
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-left text-xs uppercase text-slate-500 dark:border-slate-700">
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">Incident</th>
                <th className="py-2 pr-3">Host</th>
                <th className="py-2 pr-3">When (data time)</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3 text-right">Combined score</th>
                <th className="py-2 pr-3 text-right">Alerts</th>
                <th className="py-2 pr-3">Status</th>
              </tr>
            </thead>
            <tbody>
              {incidents.data.items.map((i) => (
                <tr key={i.id} className="border-b border-slate-100 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50">
                  <td className="py-2 pr-3 text-slate-500">{i.id}</td>
                  <td className="py-2 pr-3">
                    <Link to={`/incidents/${i.id}`} className="font-medium text-blue-700 hover:underline dark:text-blue-400">
                      {i.title}
                    </Link>
                    <div className="text-xs text-slate-500">{i.rule} {i.incident_type.replace("_", " ")}</div>
                  </td>
                  <td className="py-2 pr-3 font-mono text-xs">{i.host_ip}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{eventSpan(i.first_seen, i.last_seen)}</td>
                  <td className="py-2 pr-3"><SeverityBadge severity={i.severity} /></td>
                  <td className="py-2 pr-3 text-right tabular-nums">{i.combined_score.toFixed(3)}</td>
                  <td className="py-2 pr-3 text-right tabular-nums">{i.alert_count}</td>
                  <td className="py-2 pr-3"><StatusBadge status={i.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
