import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";

import type { DashboardSummary, Severity } from "../../api/types";
import { SeverityBadge, StatusBadge, eventSpan } from "../security/badges";

const BAR: Record<Severity, string> = {
  critical: "border-l-sev-critical",
  high: "border-l-sev-high",
  medium: "border-l-sev-medium",
  low: "border-l-slate-600",
};

/**
 * "INCIDENTS": the latest incidents as cards with a coloured left bar. Cards that appear while the
 * page is open slide in with one short red flash; the ones present at first load do not.
 */
export function IncidentFeed({ d }: { d: DashboardSummary }) {
  const known = useRef<Set<string> | null>(null);
  const key = (i: { id: number; created_at: string }) => `${i.id}@${i.created_at}`;
  if (known.current === null) known.current = new Set(d.latest_incidents.map(key));
  const fresh = new Set(d.latest_incidents.map(key).filter((k) => !known.current!.has(k)));
  // Remember them once this render is on screen, so the flash plays only once.
  useEffect(() => {
    fresh.forEach((k) => known.current!.add(k));
  });

  return (
    <section className="card" aria-labelledby="incidents-title">
      <div className="mb-3 flex items-center justify-between">
        <h2 id="incidents-title" className="text-sm font-bold uppercase tracking-[0.2em] text-slate-300">Incidents</h2>
        <Link to="/incidents" className="text-sm text-indigo-300 hover:underline">All incidents</Link>
      </div>
      {d.latest_incidents.length === 0 ? (
        <p className="text-sm text-slate-400">
          No incidents yet. One appears when a phishing click on a host is followed by that host's own suspicious network activity.
        </p>
      ) : (
        <ul className="space-y-2">
          {d.latest_incidents.map((i) => (
            <li key={key(i)} className={fresh.has(key(i)) ? "flash-in rounded-lg" : "rounded-lg"}>
              <Link to={`/incidents/${i.id}`}
                    className={`block rounded-lg border border-l-4 border-slate-800 ${BAR[i.severity]} bg-slate-950/60 px-4 py-3 transition-colors duration-200 hover:bg-slate-800/70`}>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={i.severity} />
                  <StatusBadge status={i.status} />
                  <span className="font-mono text-sm font-semibold text-white">{i.host_ip ?? "-"}</span>
                  <span className="ml-auto font-mono text-xs text-slate-500">{eventSpan(i.first_seen, i.last_seen)}</span>
                </div>
                <p className="mt-1.5 text-sm text-slate-200">#{i.id} {i.title}</p>
                <p className="mt-0.5 font-mono text-xs text-slate-500">score {i.combined_score.toFixed(3)}</p>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
