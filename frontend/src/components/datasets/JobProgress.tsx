import { Square } from "lucide-react";

import { isActive } from "../../api/types";
import { useCancelJob, useJob } from "../../hooks/useJobs";
import { JobStatusBadge } from "../JobStatusBadge";
import { ProgressBar } from "../ProgressBar";

/** Live progress of one background job: bar, message, last log lines and a Cancel button. */
export function JobProgress({ jobId, title }: { jobId: number; title: string }) {
  const { data: job } = useJob(jobId);
  const cancel = useCancelJob();
  if (!job) return <p className="text-sm text-slate-500">Loading job #{jobId}...</p>;

  const lastLines = job.logs.trim().split("\n").slice(-4).join("\n");
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium">
          {title} <span className="font-mono text-xs text-slate-500">(job #{job.id})</span>
        </p>
        <div className="flex items-center gap-2">
          <JobStatusBadge status={job.status} />
          {isActive(job.status) && (
            <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => cancel.mutate(job.id)} disabled={cancel.isPending}>
              <Square className="h-3 w-3" aria-hidden /> Cancel
            </button>
          )}
        </div>
      </div>
      <div className="flex items-center gap-2">
        <ProgressBar value={job.progress} status={job.status} label={`${title} progress`} />
        <span className="w-10 text-right text-xs tabular-nums">{job.progress}%</span>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">{job.message}</p>
      {job.error && <p className="rounded-lg bg-red-50 p-2 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{job.error}</p>}
      {lastLines && (
        <pre className="max-h-28 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-100 p-2 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300">
          {lastLines}
        </pre>
      )}
    </div>
  );
}
