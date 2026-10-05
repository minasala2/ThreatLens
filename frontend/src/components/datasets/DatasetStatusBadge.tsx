import { AlertTriangle, Ban, CheckCircle2, Clock, Loader2, XCircle } from "lucide-react";

import type { DatasetStatus } from "../../api/types";

const CONFIG: Record<DatasetStatus, { label: string; className: string; Icon: typeof Clock }> = {
  queued: { label: "Queued", className: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300", Icon: Clock },
  ingesting: { label: "Ingesting", className: "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300", Icon: Loader2 },
  profiling: { label: "Profiling", className: "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300", Icon: Loader2 },
  cleaning: { label: "Cleaning", className: "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300", Icon: Loader2 },
  ready: { label: "Ready", className: "bg-green-100 text-green-700 dark:bg-green-950 dark:text-green-300", Icon: CheckCircle2 },
  failed: { label: "Failed", className: "bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300", Icon: XCircle },
  cancelled: { label: "Cancelled", className: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300", Icon: Ban },
};

/** Status chip. A ready dataset the user has not confirmed yet shows "Needs review". */
export function DatasetStatusBadge({ status, confirmed }: { status: DatasetStatus; confirmed: boolean }) {
  if (status === "ready" && !confirmed) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-xs font-semibold text-amber-800 dark:bg-amber-950 dark:text-amber-300">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden /> Needs review
      </span>
    );
  }
  const { label, className, Icon } = CONFIG[status];
  const spinning = status === "ingesting" || status === "profiling" || status === "cleaning";
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${className}`}>
      <Icon className={`h-3.5 w-3.5 ${spinning ? "animate-spin" : ""}`} aria-hidden />
      {label}
    </span>
  );
}

export const TYPE_LABELS: Record<string, string> = {
  network_flow: "Network flows",
  phishing_url: "Phishing URLs",
  phishing_text: "Phishing e-mails",
  unknown: "Unknown",
};
