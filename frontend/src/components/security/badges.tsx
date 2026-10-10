// Small shared pieces for the Phase 8 pages: severity / status badges, the live dot, event times.

import { useEffect, useState } from "react";

import type { AlertSource, AlertStatus, IncidentStatus, Severity } from "../../api/types";

// Brand severity colours (brand-ui): amber is used ONLY here, for "medium".
const SEVERITY_STYLE: Record<Severity, string> = {
  low: "bg-slate-700 text-slate-200",
  medium: "bg-sev-medium text-slate-950",
  high: "bg-sev-high text-white",
  critical: "bg-sev-critical text-white shadow-[0_0_12px_rgba(239,29,38,0.55)]",
};

/** The word is always shown, so colour is never the only signal. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-bold uppercase tracking-wide ${SEVERITY_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<AlertStatus | IncidentStatus, string> = {
  new: "bg-indigo-950 text-indigo-300 ring-1 ring-inset ring-indigo-800",
  open: "bg-indigo-950 text-indigo-300 ring-1 ring-inset ring-indigo-800",
  acknowledged: "bg-slate-800 text-slate-200 ring-1 ring-inset ring-slate-700",
  investigating: "bg-slate-800 text-slate-200 ring-1 ring-inset ring-slate-700",
  resolved: "bg-slate-800 text-slate-400",
  false_positive: "bg-slate-800 text-slate-500 line-through decoration-slate-600",
};

export const statusLabel = (status: string) => status.replace("_", " ");

export function StatusBadge({ status }: { status: AlertStatus | IncidentStatus }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-semibold capitalize ${STATUS_STYLE[status]}`}>
      {statusLabel(status)}
    </span>
  );
}

export const SOURCE_LABEL: Record<AlertSource, string> = {
  phishing: "Phishing scanner",
  "ids-ml": "Network model",
  "ids-rule": "Network rule",
  "ids-anomaly": "Anomaly model",
};

/** Event times are naive (the dataset's own clock): show them exactly as stored. */
export const eventTime = (t: string | null | undefined) => (t ? t.replace("T", " ").slice(0, 16) : "-");

/** "2017-07-06 15:07 - 15:44" (the date only once when both ends are on the same day). */
export function eventSpan(first: string | null | undefined, last: string | null | undefined): string {
  const a = eventTime(first);
  const b = eventTime(last);
  if (!last || a === b) return a;
  return a.slice(0, 10) === b.slice(0, 10) ? `${a} - ${b.slice(11)}` : `${a} - ${b}`;
}

/**
 * A phishing click whose event time is more than a day before it was scanned was typed in by
 * hand to replay a dataset (the demo replays CIC-IDS2017, which has no phishing click).
 */
export function isReplayedClick(eventTimeIso: string, createdAtIso: string): boolean {
  const event = new Date(eventTimeIso.replace(" ", "T")).getTime(); // naive -> read as local
  return new Date(createdAtIso).getTime() - event > 24 * 3600 * 1000;
}

/** Green pulsing dot while the 5-second polling works; grey when the backend does not answer. */
export function LiveIndicator({ updatedAt, isError }: { updatedAt: number; isError: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const ago = updatedAt ? Math.max(0, Math.round((now - updatedAt) / 1000)) : null;
  return (
    <span
      role="status"
      className="inline-flex items-center gap-2 rounded-full bg-slate-100 px-3 py-1 text-xs font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300"
      title="This page asks the backend for new data every 5 seconds."
    >
      <span className="relative flex h-2.5 w-2.5">
        {!isError && <span className="absolute inline-flex h-full w-full rounded-full bg-brand-red opacity-60 motion-safe:animate-[ping_2.5s_cubic-bezier(0,0,0.2,1)_infinite]" />}
        <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ${isError ? "bg-slate-500" : "bg-brand-red"}`} />
      </span>
      {isError ? "Not live: backend offline" : `Live${ago !== null ? ` · updated ${ago} s ago` : ""}`}
    </span>
  );
}
