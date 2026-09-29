import { Play, Square } from "lucide-react";
import { useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";

import { API_URL } from "../api/client";
import { isActive } from "../api/types";
import { JobStatusBadge } from "../components/JobStatusBadge";
import { PageHeader } from "../components/PageHeader";
import { ProgressBar } from "../components/ProgressBar";
import { useHealth } from "../hooks/useHealth";
import { useCancelJob, useJob, useJobList, useStartDemoJob } from "../hooks/useJobs";
import { formatDateTime, formatDuration } from "../lib/format";

export function SystemPage() {
  // The selected job id lives in the URL (?job=3), so refreshing the page keeps it.
  const [searchParams, setSearchParams] = useSearchParams();
  const jobs = useJobList();
  const startDemo = useStartDemoJob();

  const urlJobId = Number(searchParams.get("job")) || null;
  const selectedId = urlJobId ?? jobs.data?.[0]?.id ?? null;

  function selectJob(id: number) {
    setSearchParams({ job: String(id) });
  }

  return (
    <>
      <PageHeader
        title="System"
        description="Backend health and background jobs."
        help="Long tasks (cleaning, training, PCAP analysis) run as background jobs on the server. The page only asks for their progress every second, so you can refresh or close the page without stopping them. The demo job just counts to 20 to prove this works."
      />

      <div className="grid gap-6 lg:grid-cols-3">
        <HealthCard />

        <section className="card lg:col-span-2" aria-labelledby="demo-title">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 id="demo-title" className="font-semibold">Demo job</h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">
                A 20-second job that reports progress every second.
              </p>
            </div>
            <button
              type="button"
              className="btn-primary"
              disabled={startDemo.isPending}
              onClick={() => startDemo.mutate(undefined, { onSuccess: (job) => selectJob(job.id) })}
            >
              <Play className="h-4 w-4" aria-hidden /> {startDemo.isPending ? "Starting..." : "Run demo job"}
            </button>
          </div>
          <div className="mt-5">
            {selectedId !== null ? (
              <JobPanel jobId={selectedId} />
            ) : (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                No jobs yet: click <strong>Run demo job</strong> to start one.
              </p>
            )}
          </div>
        </section>
      </div>

      <section className="card mt-6" aria-labelledby="jobs-title">
        <h2 id="jobs-title" className="mb-3 font-semibold">Recent jobs</h2>
        {jobs.isError ? (
          <p className="text-sm text-red-600 dark:text-red-400">Could not load jobs: {jobs.error.message}</p>
        ) : !jobs.data ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : jobs.data.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">No jobs yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="w-40 py-2 pr-4">Progress</th>
                  <th className="py-2 pr-4">Started</th>
                  <th className="py-2">Duration</th>
                </tr>
              </thead>
              <tbody>
                {jobs.data.map((job) => (
                  <tr
                    key={job.id}
                    onClick={() => selectJob(job.id)}
                    className={`cursor-pointer border-t border-slate-100 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50 ${
                      job.id === selectedId ? "bg-indigo-50/60 dark:bg-indigo-950/40" : ""
                    }`}
                  >
                    <td className="py-2 pr-4">
                      <button type="button" className="font-mono text-indigo-600 underline dark:text-indigo-400" onClick={() => selectJob(job.id)}>
                        #{job.id}
                      </button>
                    </td>
                    <td className="py-2 pr-4">{job.type}</td>
                    <td className="py-2 pr-4"><JobStatusBadge status={job.status} /></td>
                    <td className="py-2 pr-4">
                      <div className="flex items-center gap-2">
                        <ProgressBar value={job.progress} status={job.status} label={`Job ${job.id} progress`} size="sm" />
                        <span className="w-9 text-right text-xs tabular-nums">{job.progress}%</span>
                      </div>
                    </td>
                    <td className="py-2 pr-4 whitespace-nowrap">{formatDateTime(job.started_at ?? job.created_at)}</td>
                    <td className="py-2 tabular-nums">{formatDuration(job.started_at, job.finished_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function HealthCard() {
  const { data, isError, error, dataUpdatedAt, errorUpdatedAt } = useHealth();
  const lastChecked = Math.max(dataUpdatedAt, errorUpdatedAt);

  const rows: [string, string][] = isError
    ? [
        ["Backend", "Offline"],
        ["Reason", error.message],
      ]
    : [
        ["Backend", data ? (data.status === "ok" ? "Online" : "Online (degraded)") : "Checking..."],
        ["Version", data?.version ?? "-"],
        ["Database", data?.db ?? "-"],
        ["Server time", formatDateTime(data?.time)],
      ];

  return (
    <section className="card" aria-labelledby="health-title">
      <h2 id="health-title" className="mb-3 font-semibold">Health</h2>
      <dl className="space-y-2 text-sm">
        {rows.map(([label, value]) => (
          <div key={label} className="flex justify-between gap-4">
            <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
            <dd className={`text-right font-medium ${isError ? "text-red-600 dark:text-red-400" : ""}`}>{value}</dd>
          </div>
        ))}
        <div className="flex justify-between gap-4">
          <dt className="text-slate-500 dark:text-slate-400">API</dt>
          <dd className="truncate text-right font-mono text-xs">{API_URL}</dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-slate-500 dark:text-slate-400">Last check</dt>
          <dd className="text-right">{lastChecked ? new Date(lastChecked).toLocaleTimeString() : "-"}</dd>
        </div>
      </dl>
    </section>
  );
}

function JobPanel({ jobId }: { jobId: number }) {
  const { data: job, isError, error } = useJob(jobId);
  const cancel = useCancelJob();
  const logRef = useRef<HTMLPreElement>(null);

  // Keep the newest log line visible.
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [job?.logs]);

  if (isError) return <p className="text-sm text-red-600 dark:text-red-400">Could not load job #{jobId}: {error.message}</p>;
  if (!job) return <p className="text-sm text-slate-500">Loading job #{jobId}...</p>;

  const active = isActive(job.status);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-sm">Job #{job.id}</span>
          <JobStatusBadge status={job.status} />
          <span className="text-sm text-slate-500 dark:text-slate-400">{job.message}</span>
        </div>
        {active && (
          <button type="button" className="btn-danger" disabled={cancel.isPending} onClick={() => cancel.mutate(job.id)}>
            <Square className="h-4 w-4" aria-hidden /> {cancel.isPending ? "Cancelling..." : "Cancel"}
          </button>
        )}
      </div>

      <div className="flex items-center gap-3">
        <ProgressBar value={job.progress} status={job.status} label={`Job ${job.id} progress`} />
        <span className="w-12 text-right text-sm font-semibold tabular-nums">{job.progress}%</span>
      </div>

      {job.error && (
        <p className="rounded-lg bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">Error: {job.error}</p>
      )}

      <div>
        <h3 className="mb-1 text-xs font-semibold uppercase text-slate-500 dark:text-slate-400">Log</h3>
        <pre
          ref={logRef}
          tabIndex={0}
          aria-label={`Log of job ${job.id}`}
          className="h-48 overflow-y-auto rounded-lg bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100 dark:bg-black"
        >
          {job.logs || "(no log lines yet)"}
        </pre>
      </div>
    </div>
  );
}
