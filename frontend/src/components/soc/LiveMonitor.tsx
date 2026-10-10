import { Link } from "react-router-dom";

import type { LiveStatus } from "../../api/types";
import { eventTime } from "../security/badges";
import { useCountUp } from "./useCountUp";

/** Radar: rings, cross-hair and (while live mode runs) a slowly turning red sweep. */
function Radar({ on }: { on: boolean }) {
  return (
    <svg viewBox="0 0 200 200" className="h-44 w-44 shrink-0" role="img" aria-label={on ? "Live monitor scanning" : "Live monitor off"}>
      <defs>
        <radialGradient id="radar-fade" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#EF1D26" stopOpacity={on ? 0.12 : 0} />
          <stop offset="100%" stopColor="#EF1D26" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="sweep" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="#EF1D26" stopOpacity="0" />
          <stop offset="100%" stopColor="#EF1D26" stopOpacity="0.55" />
        </linearGradient>
      </defs>
      <circle cx="100" cy="100" r="96" fill="url(#radar-fade)" stroke="#3d3d3d" />
      {[72, 48, 24].map((r) => <circle key={r} cx="100" cy="100" r={r} fill="none" stroke="#333333" />)}
      <line x1="4" y1="100" x2="196" y2="100" stroke="#333333" />
      <line x1="100" y1="4" x2="100" y2="196" stroke="#333333" />
      {on ? (
        <g className="radar-sweep">
          <path d="M100 100 L100 4 A96 96 0 0 1 183.1 52 Z" fill="url(#sweep)" />
          <line x1="100" y1="100" x2="183.1" y2="52" stroke="#EF1D26" strokeWidth="2" />
        </g>
      ) : (
        <text x="100" y="105" textAnchor="middle" className="fill-slate-500" style={{ fontSize: 12, fontFamily: "Poppins" }}>OFF</text>
      )}
      <circle cx="100" cy="100" r="3" fill={on ? "#EF1D26" : "#5a5a5a"} />
    </svg>
  );
}

function BigNumber({ label, value, sub }: { label: string; value: number; sub: string }) {
  const shown = useCountUp(value, 400);
  return (
    <div>
      <p className="text-[11px] font-semibold uppercase tracking-[0.15em] text-slate-400">{label}</p>
      <p className="font-mono text-5xl font-semibold tabular-nums text-white">{Math.round(shown).toLocaleString()}</p>
      <p className="text-xs text-slate-500">{sub}</p>
    </div>
  );
}

/** "LIVE MONITOR": only the existing /api/live/status data (SYN rule + DNS watch). */
export function LiveMonitor({ live }: { live: LiveStatus | undefined }) {
  const on = !!live?.running;
  const dns = live?.dns;
  const feed = dns?.last_flagged ?? [];
  return (
    <section className="card flex flex-col gap-4" aria-labelledby="live-monitor-title">
      <div className="flex items-center justify-between">
        <h2 id="live-monitor-title" className="text-sm font-bold uppercase tracking-[0.2em] text-slate-300">Live monitor</h2>
        <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${on ? "bg-indigo-950 text-indigo-300 ring-1 ring-inset ring-indigo-800" : "bg-slate-800 text-slate-400"}`}>
          {on ? "Scanning" : "Live monitor off"}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-6">
        <Radar on={on} />
        <div className="grid flex-1 gap-4">
          <BigNumber label="SYN packets / min" value={live?.syn_packets_last_minute ?? 0}
                     sub={on ? `rule check every ${live?.check_every_s ?? 60} s` : "start it on Network Analyzer > Live"} />
          <BigNumber label="Websites checked" value={dns?.counts.names ?? 0}
                     sub={dns?.running ? `${dns.counts.flagged} flagged, ${dns.counts.review} need review` : "DNS watch off"} />
        </div>
      </div>
      <div>
        <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-[0.15em] text-slate-400">Last flagged websites</h3>
        {feed.length === 0 ? (
          <p className="text-sm text-slate-500">{on ? "Nothing flagged yet." : "No live data. Start live mode to watch this laptop."}</p>
        ) : (
          <ul className="space-y-1.5">
            {feed.slice(0, 5).map((f) => (
              <li key={`${f.hostname}-${f.at}`} className="slide-in flex items-center gap-3 rounded-lg border-l-2 border-brand-red bg-slate-950/60 px-3 py-1.5">
                <span className="min-w-0 flex-1 truncate font-mono text-sm text-slate-100" title={f.hostname}>{f.hostname}</span>
                <span className="font-mono text-sm font-semibold tabular-nums text-red-300">{(f.score * 100).toFixed(1)}%</span>
                <span className="font-mono text-xs text-slate-500">{eventTime(f.at).slice(11)}</span>
                {f.alert_id ? <Link to="/alerts" className="text-xs text-indigo-300 hover:underline">#{f.alert_id}</Link> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
