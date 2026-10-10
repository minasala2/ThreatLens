import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";

import type { DashboardSummary } from "../../api/types";
import { LiveIndicator } from "../security/badges";
import { EnableAlertsButton } from "../security/EnableAlertsButton";

/** An OPEN (or investigating) incident rated high or critical among the latest ones. */
export function threatOf(d: DashboardSummary | undefined) {
  return d?.latest_incidents.find(
    (i) => (i.status === "open" || i.status === "investigating") && (i.severity === "high" || i.severity === "critical"),
  );
}

function LiveClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  return (
    <div className="text-right">
      <p className="font-mono text-2xl font-semibold tabular-nums text-slate-100" aria-label="Local time">
        {now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}
      </p>
      <p className="font-mono text-xs text-slate-500">{now.toLocaleDateString([], { weekday: "short", day: "2-digit", month: "short", year: "numeric" })}</p>
    </div>
  );
}

/** Logo + tagline, the big SYSTEM STATUS pill, a live clock, the live dot and the alert controls. */
export function SocHeader({ d, updatedAt, isError }: { d: DashboardSummary | undefined; updatedAt: number; isError: boolean }) {
  const threat = threatOf(d);
  return (
    <header className="mb-6 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 className="sr-only">Dashboard</h1>
        {/* The horizontal logo already carries the tagline "Wellness starts with security" under the name. */}
        <img src="/brand/logo-horizontal-light.svg" alt="THREAT LENS - Wellness starts with security" className="h-12 w-auto sm:h-14" />
      </div>

      <div
        role="status"
        aria-live="polite"
        className={`flex items-center gap-3 rounded-2xl px-5 py-3 ${threat ? "status-threat" : "status-clear"}`}
        title={threat ? `Incident #${threat.id}: ${threat.title}` : "No open high or critical incident"}
      >
        {threat ? <ShieldAlert className="h-7 w-7" aria-hidden /> : <ShieldCheck className="h-7 w-7 text-slate-400" aria-hidden />}
        <div className="leading-tight">
          <p className={`text-[10px] font-semibold uppercase tracking-[0.3em] ${threat ? "text-red-100" : "text-slate-500"}`}>System status</p>
          <p className="text-xl font-extrabold tracking-wide sm:text-2xl">{threat ? "THREAT DETECTED" : "ALL CLEAR"}</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-4">
        <LiveClock />
        <div className="flex flex-col items-end gap-2">
          <LiveIndicator updatedAt={updatedAt} isError={isError} />
          <EnableAlertsButton />
        </div>
      </div>
    </header>
  );
}
