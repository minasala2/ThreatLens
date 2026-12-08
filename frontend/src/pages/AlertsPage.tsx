import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import type { AlertFilters, AlertSource, AlertStatus, Severity } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { AlertDrawer } from "../components/security/AlertDrawer";
import { LiveIndicator, SOURCE_LABEL, SeverityBadge, StatusBadge, eventSpan, statusLabel } from "../components/security/badges";
import { useAlerts } from "../hooks/useSecurity";

const PAGE_SIZE = 50;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SOURCES: AlertSource[] = ["phishing", "ids-ml", "ids-rule"];
const STATUSES: AlertStatus[] = ["new", "acknowledged", "resolved", "false_positive"];
// What the detectors raise today: the URL model, the network model's classes, the two rules.
const TYPES = ["phishing_url", "DoS/DDoS", "BruteForce", "PortScan", "port_scan", "brute_force", "syn_flood"];

/** Filters live in the address bar (?host_ip=...), so other pages can link to a filtered list. */
export function AlertsPage() {
  const [params, setParams] = useSearchParams();
  const [openId, setOpenId] = useState<number | null>(null);
  const get = (k: string) => params.get(k) ?? "";
  const filters: AlertFilters = {
    severity: (get("severity") || undefined) as Severity | undefined,
    source: (get("source") || undefined) as AlertSource | undefined,
    alert_type: get("alert_type") || undefined,
    status: (get("status") || undefined) as AlertStatus | undefined,
    host_ip: get("host_ip") || undefined,
    start: get("start") || undefined,
    end: get("end") || undefined,
    page: Number(get("page") || 1),
    size: PAGE_SIZE,
  };
  const alerts = useAlerts(filters);

  const setFilter = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page"); // a new filter starts again at page 1
    setParams(next, { replace: true });
  };

  const total = alerts.data?.total ?? 0;
  const page = filters.page ?? 1;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div>
      <PageHeader
        title="Alerts"
        description="Everything the phishing scanner and the network analyzer raised, newest event first."
        help="Times are DATA times (when it happened in the dataset, e.g. 2017 for CIC-IDS2017), not when Threatifier stored the alert. Repeats are already merged: repeat clicks within 1 h and network episodes with gaps under 5 minutes extend one alert. Click a row for the evidence."
      />

      <div className="card mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Select label="Severity" value={get("severity")} options={SEVERITIES} onChange={(v) => setFilter("severity", v)} />
        <Select label="Source" value={get("source")} options={SOURCES} format={(s) => SOURCE_LABEL[s as AlertSource]} onChange={(v) => setFilter("source", v)} />
        <Select label="Type" value={get("alert_type")} options={TYPES} onChange={(v) => setFilter("alert_type", v)} />
        <Select label="Status" value={get("status")} options={STATUSES} format={statusLabel} onChange={(v) => setFilter("status", v)} />
        <label className="text-sm">
          <span className="mb-1 block text-slate-500 dark:text-slate-400">Host IP</span>
          <input className="input-field w-full" placeholder="e.g. 192.168.10.8" value={get("host_ip")} onChange={(e) => setFilter("host_ip", e.target.value.trim())} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block text-slate-500 dark:text-slate-400">From (data time)</span>
          <input type="datetime-local" className="input-field w-full" value={get("start")} onChange={(e) => setFilter("start", e.target.value)} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block text-slate-500 dark:text-slate-400">To (data time)</span>
          <input type="datetime-local" className="input-field w-full" value={get("end")} onChange={(e) => setFilter("end", e.target.value)} />
        </label>
        <div className="flex items-end">
          <button type="button" className="btn-secondary w-full" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
            Clear filters
          </button>
        </div>
      </div>

      <div className="mb-2 flex items-center justify-between gap-3 text-sm text-slate-500 dark:text-slate-400">
        <span>{total.toLocaleString()} alert(s)</span>
        <LiveIndicator updatedAt={alerts.dataUpdatedAt} isError={alerts.isError} />
      </div>

      <div className="card overflow-x-auto">
        {alerts.isPending ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : alerts.isError && !alerts.data ? (
          <p className="text-sm text-red-600">{alerts.error.message}</p>
        ) : alerts.data.items.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            No alerts match. Alerts come from the Phishing Scanner (a Phishing verdict or an OpenPhish listing) and from the Network
            Analyzer with "Create alerts" on.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-left text-xs uppercase text-slate-500 dark:border-slate-700">
                <th className="py-2 pr-3">When (data time)</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Alert</th>
                <th className="py-2 pr-3">Host</th>
                <th className="py-2 pr-3 text-right">Score</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Incident</th>
              </tr>
            </thead>
            <tbody>
              {alerts.data.items.map((a) => (
                <tr
                  key={a.id}
                  className="cursor-pointer border-b border-slate-100 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
                  onClick={() => setOpenId(a.id)}
                >
                  <td className="py-2 pr-3 font-mono text-xs">{eventSpan(a.first_seen ?? a.event_time, a.last_seen)}</td>
                  <td className="py-2 pr-3"><SeverityBadge severity={a.severity} /></td>
                  <td className="py-2 pr-3">
                    <button type="button" className="text-left font-medium text-blue-700 hover:underline dark:text-blue-400" onClick={() => setOpenId(a.id)}>
                      {a.title}
                    </button>
                    <div className="text-xs text-slate-500">
                      #{a.id} · {SOURCE_LABEL[a.source]} · {a.alert_type}
                      {a.hit_count > 1 ? ` · ${a.hit_count} hits` : ""}
                    </div>
                  </td>
                  <td className="py-2 pr-3 font-mono text-xs">
                    {a.host_ip ?? "-"}
                    {a.evidence.host_role && <div className="font-sans text-slate-500">{a.evidence.host_role}</div>}
                  </td>
                  <td className="py-2 pr-3 text-right tabular-nums">{a.score.toFixed(3)}</td>
                  <td className="py-2 pr-3"><StatusBadge status={a.status} /></td>
                  <td className="py-2 pr-3" onClick={(e) => e.stopPropagation()}>
                    {a.incident_ids.map((id) => (
                      <Link key={id} to={`/incidents/${id}`} className="mr-2 text-blue-700 hover:underline dark:text-blue-400">
                        #{id}
                      </Link>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {pages > 1 && (
        <div className="mt-3 flex items-center justify-end gap-3 text-sm">
          <button type="button" className="btn-secondary" disabled={page <= 1} onClick={() => setFilter("page", String(page - 1))}>
            Previous
          </button>
          <span>
            Page {page} of {pages}
          </span>
          <button type="button" className="btn-secondary" disabled={page >= pages} onClick={() => setFilter("page", String(page + 1))}>
            Next
          </button>
        </div>
      )}

      {openId !== null && <AlertDrawer alertId={openId} onClose={() => setOpenId(null)} />}
    </div>
  );
}

function Select({ label, value, options, onChange, format = (s) => s }: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
  format?: (s: string) => string;
}) {
  return (
    <label className="text-sm">
      <span className="mb-1 block text-slate-500 dark:text-slate-400">{label}</span>
      <select className="input-field w-full capitalize" value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All</option>
        {options.map((o) => (
          <option key={o} value={o}>{format(o)}</option>
        ))}
      </select>
    </label>
  );
}
