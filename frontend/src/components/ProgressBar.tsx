import type { JobStatus } from "../api/types";

const BAR_COLOURS: Record<JobStatus, string> = {
  queued: "bg-slate-400",
  running: "bg-indigo-600",
  succeeded: "bg-green-600",
  failed: "bg-red-600",
  cancelled: "bg-amber-500",
};

interface Props {
  value: number; // 0-100
  status: JobStatus;
  label: string; // for screen readers, e.g. "Job 3 progress"
  size?: "sm" | "md";
}

export function ProgressBar({ value, status, label, size = "md" }: Props) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuenow={pct}
      aria-valuemin={0}
      aria-valuemax={100}
      className={`w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800 ${size === "sm" ? "h-1.5" : "h-3"}`}
    >
      <div
        className={`h-full rounded-full transition-all duration-500 ${BAR_COLOURS[status]} ${status === "running" ? "animate-pulse" : ""}`}
        style={{ width: `${pct}%` }}
      />
    </div>
  );
}
