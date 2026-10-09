// Small shared pieces for the Phase 8 pages: severity / status badges, the live dot, event times.

import { useEffect, useState } from "react";

import type { AlertSource, AlertStatus, IncidentStatus, Severity } from "../../api/types";

const SEVERITY_STYLE: Record<Severity, string> = {
  low: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  medium: "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-300",
  critical: "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300",
};

/** The word is always shown, so colour is never the only signal. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex rounded-full px-2 py-0.5 text-xs font-semibold capitalize ${SEVERITY_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<AlertStatus | IncidentStatus, string> = {
  new: "bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-300",
  open: "bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-300",
  acknowledged: "bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-300",
  investigating: "bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-300",
  resolved: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300",
  false_positive: "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200",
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
        {!isError && <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />}
        <span className={`relative inline-flex h-2.5 w-2.5 rounded-full ${isError ? "bg-slate-400" : "bg-emerald-500"}`} />
      </span>
      {isError ? "Not live: backend offline" : `Live${ago !== null ? ` · updated ${ago} s ago` : ""}`}
    </span>
  );
}
