import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import type { DashboardSummary } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { EnableAlertsButton } from "../components/security/EnableAlertsButton";
import { LiveIndicator, SOURCE_LABEL, SeverityBadge, StatusBadge, eventSpan, eventTime } from "../components/security/badges";
import { useDashboard } from "../hooks/useSecurity";
import { AXIS, fmt3, seriesColor, useIsDark } from "../lib/charts";

const SLOT_LABEL: Record<string, string> = { phishing_url: "Phishing URL model", network_supervised: "Network model" };

export function DashboardPage() {
  const dashboard = useDashboard();
  const d = dashboard.data;

  return (
    <div>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <PageHeader
          title="Dashboard"
          description="Incidents, alerts and the active models at a glance."
          help="'Last 24 h' uses the DATA clock: the 24 hours before the latest alert's time. The demo replays CIC-IDS2017 (July 2017), so the wall clock's last 24 h would always be empty. The page refreshes every 5 seconds."
        />
        <div className="flex items-center gap-3">
          <EnableAlertsButton />
          <LiveIndicator updatedAt={dashboard.dataUpdatedAt} isError={dashboard.isError} />
        </div>
      </div>

      {dashboard.isPending ? (
        <p className="text-sm text-slate-500">Loading...</p>
      ) : !d ? (
        <p className="text-sm text-red-600">{dashboard.error?.message}</p>
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <Tile label="Open incidents" value={d.open_incidents.toLocaleString()} note="open or investigating" to="/incidents" />
            <Tile
              label="Alerts, last 24 h"
              value={d.alerts_last_24h.toLocaleString()}
              note={d.data_now ? `data time up to ${eventTime(d.data_now)} · ${d.alerts_total.toLocaleString()} in total` : "no alerts yet"}
              to="/alerts"
            />
            <Tile label="Phishing scans" value={d.phishing_scans.toLocaleString()} note="URLs scanned (all time)" to="/phishing" />
            {d.models.map((m) => (
              <Tile
                key={m.slot}
                label={`${SLOT_LABEL[m.slot] ?? m.slot} macro-F1`}
                value={m.test_macro_f1 === null ? "-" : fmt3(m.test_macro_f1)}
                note={m.name ? `${m.name} (test split)` : "no active model"}
                to="/models"
              />
            ))}
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <LatestIncidents d={d} />
            <AlertsByType d={d} />
          </div>
        </div>
      )}
    </div>
  );
}

function Tile({ label, value, note, to }: { label: string; value: string; note: string; to: string }) {
  return (
    <Link to={to} className="card block transition hover:ring-2 hover:ring-blue-200 dark:hover:ring-blue-900">
      <p className="text-sm text-slate-500 dark:text-slate-400">{label}</p>
      <p className="mt-1 text-3xl font-semibold tabular-nums">{value}</p>
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{note}</p>
    </Link>
  );
}

function LatestIncidents({ d }: { d: DashboardSummary }) {
  return (
    <section className="card">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-lg font-semibold">Latest incidents</h2>
        <Link to="/incidents" className="text-sm text-blue-700 hover:underline dark:text-blue-400">All incidents</Link>
      </div>
      {d.latest_incidents.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          No incidents yet. One appears when a phishing click on a host is followed by that host's own suspicious network activity.
        </p>
      ) : (
        <ul className="divide-y divide-slate-100 dark:divide-slate-800">
          {d.latest_incidents.map((i) => (
            <li key={i.id} className="py-3">
              <Link to={`/incidents/${i.id}`} className="font-medium text-blue-700 hover:underline dark:text-blue-400">
                #{i.id} {i.title}
              </Link>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <SeverityBadge severity={i.severity} />
                <StatusBadge status={i.status} />
                <span>score {i.combined_score.toFixed(3)}</span>
                <span className="font-mono">{eventSpan(i.first_seen, i.last_seen)}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** One series (alert count) per type: a single colour, no legend; the title names it. */
function AlertsByType({ d }: { d: DashboardSummary }) {
  const dark = useIsDark();
  const rows = d.alerts_by_type.map((t) => ({ name: `${t.alert_type} (${SOURCE_LABEL[t.source]})`, count: t.count }));
  return (
    <section className="card">
      <h2 className="mb-3 text-lg font-semibold">Alerts by type</h2>
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">No alerts yet.</p>
      ) : (
        <>
          <div style={{ height: 40 * rows.length + 40 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} layout="vertical" margin={{ top: 4, right: 40, bottom: 4, left: 8 }}>
                <CartesianGrid horizontal={false} stroke={dark ? "#333333" : "#e2e8f0"} />
                <XAxis type="number" allowDecimals={false} {...AXIS} />
                <YAxis type="category" dataKey="name" width={200} {...AXIS} />
                <Tooltip
                  cursor={{ fill: dark ? "#1e293b" : "#f1f5f9" }}
                  contentStyle={{ background: dark ? "#1b1b1b" : "#fff", borderColor: dark ? "#333333" : "#e2e8f0" }}
                  formatter={(value) => [value, "alerts"]}
                />
                <Bar dataKey="count" fill={seriesColor(0, dark)} radius={[0, 4, 4, 0]} barSize={20} isAnimationActive={false}>
                  <LabelList dataKey="count" position="right" className="fill-slate-600 text-xs dark:fill-slate-300" />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            All alerts stored, by what raised them. Repeats are already merged into one alert.
          </p>
        </>
      )}
    </section>
  );
}
