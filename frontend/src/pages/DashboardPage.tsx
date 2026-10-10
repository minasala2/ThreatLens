import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { api } from "../api/client";
import type { DashboardSummary } from "../api/types";
import { SOURCE_LABEL } from "../components/security/badges";
import { IncidentFeed } from "../components/soc/IncidentFeed";
import { KpiTiles } from "../components/soc/KpiTiles";
import { LiveMonitor } from "../components/soc/LiveMonitor";
import { SocHeader } from "../components/soc/SocHeader";
import { useDashboard } from "../hooks/useSecurity";
import { AXIS } from "../lib/charts";

/**
 * Dashboard as a security operations centre screen (brand-ui): readable from a few metres away.
 * Same data as before (dashboard summary, polled every 5 s) plus the live-mode status.
 */
export function DashboardPage() {
  const dashboard = useDashboard();
  const live = useQuery({
    queryKey: ["live-status"],
    queryFn: api.liveStatus,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 5000),
    retry: false,
  });
  const d = dashboard.data;

  return (
    <div className="soc-bg circuit-bg -mx-4 -my-6 min-h-full px-4 py-6 sm:-mx-8 sm:px-8">
      <SocHeader d={d} updatedAt={dashboard.dataUpdatedAt} isError={dashboard.isError} />

      {dashboard.isPending ? (
        <p className="text-sm text-slate-400">Loading...</p>
      ) : !d ? (
        <p className="text-sm text-red-300">{dashboard.error?.message}</p>
      ) : (
        <div className="space-y-6">
          <KpiTiles d={d} live={live.data} />
          <div className="grid gap-6 xl:grid-cols-5">
            <div className="xl:col-span-2">
              <LiveMonitor live={live.data} />
            </div>
            <div className="xl:col-span-3">
              <IncidentFeed d={d} />
            </div>
          </div>
          <AlertsByType d={d} />
        </div>
      )}
    </div>
  );
}

/** One series (alert count) per type, in brand red; the title names it. */
function AlertsByType({ d }: { d: DashboardSummary }) {
  const rows = d.alerts_by_type.map((t) => ({ name: `${t.alert_type} (${SOURCE_LABEL[t.source]})`, count: t.count }));
  return (
    <section className="card">
      <h2 className="mb-3 text-sm font-bold uppercase tracking-[0.2em] text-slate-300">Alerts by type</h2>
      {rows.length === 0 ? (
        <p className="text-sm text-slate-400">No alerts yet.</p>
      ) : (
        <>
          <div style={{ height: 40 * rows.length + 40 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 48, bottom: 4, left: 8 }}>
                <defs>
                  <linearGradient id="bar-red" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stopColor="#CD2026" />
                    <stop offset="100%" stopColor="#EF1D26" />
                  </linearGradient>
                </defs>
                <CartesianGrid horizontal={false} stroke="#333333" />
                <XAxis type="number" allowDecimals={false} {...AXIS} />
                <YAxis type="category" dataKey="name" width={220} {...AXIS} tick={{ ...AXIS.tick, fill: "#E5E5E5" }} />
                <Tooltip cursor={{ fill: "#ffffff", fillOpacity: 0.04 }} formatter={(value) => [value, "alerts"]} />
                <Bar dataKey="count" fill="url(#bar-red)" radius={[0, 4, 4, 0]} barSize={20} isAnimationActive={false}>
                  <LabelList dataKey="count" position="right" className="fill-slate-200 font-mono text-xs" />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="mt-2 text-xs text-slate-500">All alerts stored, by what raised them. Repeats are already merged into one alert.</p>
        </>
      )}
    </section>
  );
}
