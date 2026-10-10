import { Link } from "react-router-dom";

import type { DashboardSummary, LiveStatus } from "../../api/types";
import { useCountUp } from "./useCountUp";

interface Tile {
  label: string;
  value: number | null; // null = no data ("-")
  decimals: number;
  note: string;
  to: string;
}

function KpiTile({ tile }: { tile: Tile }) {
  const shown = useCountUp(tile.value ?? 0);
  return (
    <Link to={tile.to} className="kpi-tile card block !p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.15em] text-slate-400">{tile.label}</p>
      <p className="mt-1 font-mono text-4xl font-semibold tabular-nums text-white">
        {tile.value === null ? "-" : shown.toFixed(tile.decimals)}
      </p>
      <p className="mt-1 truncate text-xs text-slate-500" title={tile.note}>{tile.note}</p>
    </Link>
  );
}

/** Six KPIs from data the app already has (dashboard summary + live status). */
export function KpiTiles({ d, live }: { d: DashboardSummary; live: LiveStatus | undefined }) {
  const f1 = (slot: string) => d.models.find((m) => m.slot === slot);
  const net = f1("network_supervised");
  const url = f1("phishing_url");
  const phishingAlerts = d.alerts_by_type.filter((t) => t.source === "phishing").reduce((n, t) => n + t.count, 0);
  const tiles: Tile[] = [
    { label: "Open incidents", value: d.open_incidents, decimals: 0, note: "open or investigating", to: "/incidents" },
    { label: "Alerts", value: d.alerts_total, decimals: 0, note: `${d.alerts_last_24h.toLocaleString()} in the last 24 h (data time)`, to: "/alerts" },
    { label: "Websites checked live", value: live?.dns.counts.names ?? 0, decimals: 0,
      note: live?.dns.running ? "DNS watch running" : "DNS watch off", to: "/network" },
    { label: "Phishing flagged", value: phishingAlerts, decimals: 0, note: `${d.phishing_scans.toLocaleString()} scans in total`, to: "/phishing" },
    { label: "Network model F1", value: net?.test_macro_f1 ?? null, decimals: 3, note: net?.name ? "macro-F1, test split" : "no active model", to: "/models" },
    { label: "URL model F1", value: url?.test_macro_f1 ?? null, decimals: 3, note: url?.name ? "macro-F1, test split" : "no active model", to: "/models" },
  ];
  return (
    <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
      {tiles.map((t) => <KpiTile key={t.label} tile={t} />)}
    </div>
  );
}
