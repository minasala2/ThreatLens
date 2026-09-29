import { Ban, CheckCircle2, Clock, Loader2, XCircle } from "lucide-react";

import type { JobStatus } from "../api/types";

const CONFIG: Record<JobStatus, { label: string; className: string; Icon: typeof Clock }> = {
  queued: { label: "Queued", className: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300", Icon: Clock },
  running: { label: "Running", className: "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300", Icon: Loader2 },
  succeeded: { label: "Succeeded", className: "bg-green-100 text-green-700 dark:bg-green-950 dark:text-green-300", Icon: CheckCircle2 },
  failed: { label: "Failed", className: "bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300", Icon: XCircle },
  cancelled: { label: "Cancelled", className: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300", Icon: Ban },
};

export function JobStatusBadge({ status }: { status: JobStatus }) {
  const { label, className, Icon } = CONFIG[status];
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${className}`}>
      <Icon className={`h-3.5 w-3.5 ${status === "running" ? "animate-spin" : ""}`} aria-hidden />
      {label}
    </span>
  );
}
