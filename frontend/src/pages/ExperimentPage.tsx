import { ArrowLeft, CheckCircle2, GitCompare, Square, XCircle } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { isActive, type Experiment, type RunSummary } from "../api/types";
import { JobStatusBadge } from "../components/JobStatusBadge";
import { PageHeader } from "../components/PageHeader";
import { ProgressBar } from "../components/ProgressBar";
import { LogPanel } from "../components/training/LogPanel";
import { useCancelJob, useJob } from "../hooks/useJobs";
import { useExperiment } from "../hooks/useTraining";
import { fmt3 } from "../lib/charts";
import { formatDateTime, formatNumber } from "../lib/format";

export const VARIANT_LABELS: Record<string, string> = { all: "all features", without_subdomain_count: "without subdomain_count" };

/** One experiment: its runs (live), the shared log, the data report and the ablation table. */
export function ExperimentPage() {
  const id = Number(useParams().id);
  const exp = useExperiment(id);
  const job = useJob(exp.data?.job_id ?? null);
  const cancel = useCancelJob();
  const navigate = useNavigate();
  const [picked, setPicked] = useState<number[]>([]);

  if (exp.isLoading) return <p className="text-sm text-slate-500">Loading experiment...</p>;
  if (exp.error || !exp.data) return <p className="text-sm text-red-600">{exp.error?.message ?? "Experiment not found."}</p>;
  const e = exp.data;
  const running = !!e.job_status && isActive(e.job_status);

  const toggle = (runId: number) =>
    setPicked((prev) => (prev.includes(runId) ? prev.filter((r) => r !== runId) : prev.length < 4 ? [...prev, runId] : prev));
  const pickedKinds = new Set(e.runs.filter((r) => picked.includes(r.id)).map((r) => r.kind));

  return (
    <>
      <Link to="/training" className="mb-3 inline-flex items-center gap-1 text-sm text-indigo-600 hover:underline dark:text-indigo-400">
        <ArrowLeft className="h-4 w-4" aria-hidden /> Training
      </Link>
      <PageHeader
        title={`Experiment #${e.id}`}
        description={`${e.name} · ${e.dataset_name} · feature set ${e.feature_set_tag} · seed ${e.settings.seed} · started ${formatDateTime(e.created_at)}`}
      />

      <section className="card mb-6 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm font-medium">
            Training job <span className="font-mono text-xs text-slate-500">#{e.job_id}</span>
          </p>
          <div className="flex items-center gap-2">
            {e.job_status && <JobStatusBadge status={e.job_status} />}
            {running && e.job_id && (
              <button type="button" className="btn-secondary px-2 py-1 text-xs" disabled={cancel.isPending} onClick={() => cancel.mutate(e.job_id!)}>
                <Square className="h-3 w-3" aria-hidden /> Cancel
              </button>
            )}
          </div>
        </div>
        {job.data && (
          <>
            <div className="flex items-center gap-2">
              <ProgressBar value={job.data.progress} status={job.data.status} label="Experiment progress" />
              <span className="w-10 text-right text-xs tabular-nums">{job.data.progress}%</span>
            </div>
            <p className="text-xs text-slate-500">{job.data.message}</p>
            {job.data.error && <p className="rounded-lg bg-red-50 p-2 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{job.data.error}</p>}
          </>
        )}
      </section>

      <section className="card mb-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-semibold">Runs</h2>
          <button
            type="button"
            className="btn-primary"
            disabled={picked.length < 2 || pickedKinds.size > 1}
            onClick={() => navigate(`/training/compare?ids=${picked.join(",")}`)}
            title="Tick 2-4 finished runs of the same kind"
          >
            <GitCompare className="h-4 w-4" aria-hidden /> Compare {picked.length > 0 ? `(${picked.length})` : ""}
          </button>
        </div>
        {pickedKinds.size > 1 && (
          <p className="mb-2 text-xs text-amber-700 dark:text-amber-400">An anomaly detector answers Benign vs Attack; it cannot be compared with 4-class models.</p>
        )}
        <RunsTable runs={e.runs} picked={picked} onToggle={toggle} />
        <p className="mt-2 text-xs text-slate-500">Macro-F1 is on the test split. For Isolation Forest it is Benign-vs-Attack (2 classes), not comparable with the 4-class runs.</p>
      </section>

      {e.ablation.length > 0 && <AblationTable rows={e.ablation} />}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">Log</h2>
          <LogPanel text={job.data?.logs ?? ""} height="max-h-96" />
        </section>
        <DataReport exp={e} />
      </div>
    </>
  );
}

function RunsTable({ runs, picked, onToggle }: { runs: RunSummary[]; picked: number[]; onToggle: (id: number) => void }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th className="py-2 pr-2"><span className="sr-only">Select</span></th>
            <th className="py-2 pr-3">Run</th>
            <th className="py-2 pr-3">Algorithm</th>
            <th className="py-2 pr-3">Features</th>
            <th className="w-48 py-2 pr-3">Progress</th>
            <th className="py-2 pr-3 text-right">Test macro-F1</th>
            <th className="py-2 pr-3 text-right">Threshold</th>
            <th className="py-2">Status</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => (
            <tr key={r.id} className="border-t border-slate-100 align-middle dark:border-slate-800">
              <td className="py-2 pr-2">
                <input
                  type="checkbox"
                  aria-label={`Select run ${r.id} for comparison`}
                  disabled={r.status !== "succeeded"}
                  checked={picked.includes(r.id)}
                  onChange={() => onToggle(r.id)}
                />
              </td>
              <td className="py-2 pr-3 tabular-nums">
                {r.status === "succeeded" ? (
                  <Link to={`/training/runs/${r.id}`} className="text-indigo-600 hover:underline dark:text-indigo-400">#{r.id}</Link>
                ) : (
                  `#${r.id}`
                )}
              </td>
              <td className="py-2 pr-3">
                {r.algorithm_label}
                {r.kind === "anomaly" && <span className="ml-1 text-xs text-amber-700 dark:text-amber-400">(anomaly)</span>}
              </td>
              <td className="py-2 pr-3 text-slate-500">{r.n_features} · {VARIANT_LABELS[r.variant] ?? r.variant}</td>
              <td className="py-2 pr-3">
                <div className="flex items-center gap-2">
                  <ProgressBar value={r.progress} status={r.status} label={`Run ${r.id} progress`} size="sm" />
                  <span className="w-9 text-right text-xs tabular-nums">{r.progress}%</span>
                </div>
              </td>
              <td className="py-2 pr-3 text-right font-semibold tabular-nums">{fmt3(r.macro_f1)}</td>
              <td className="py-2 pr-3 text-right tabular-nums">{r.threshold === null ? "-" : r.threshold.toFixed(4)}</td>
              <td className="py-2">
                <JobStatusBadge status={r.status} />
                {r.error && <p className="mt-1 max-w-xs text-xs text-red-600">{r.error}</p>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AblationTable({ rows }: { rows: Experiment["ablation"] }) {
  return (
    <section className="card mb-6">
      <h2 className="mb-1 text-lg font-semibold">Ablation: does subdomain_count matter?</h2>
      <p className="mb-3 text-sm text-slate-500">
        Test macro-F1 with and without the feature. A big drop means the models lean on it, and it may be a PhiUSIIL shortcut
        (legitimate hosts there almost never have subdomains).
      </p>
      <table className="w-full max-w-2xl text-left text-sm">
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th className="py-1 pr-3">Algorithm</th>
            <th className="py-1 pr-3 text-right">With</th>
            <th className="py-1 pr-3 text-right">Without</th>
            <th className="py-1 text-right">Change without it</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.algorithm} className="border-t border-slate-100 dark:border-slate-800">
              <td className="py-1 pr-3">{r.algorithm_label}</td>
              <td className="py-1 pr-3 text-right tabular-nums">{fmt3(r.with_feature)}</td>
              <td className="py-1 pr-3 text-right tabular-nums">{fmt3(r.without_feature)}</td>
              <td className="py-1 text-right font-semibold tabular-nums">{r.drop === null ? "-" : `${r.drop > 0 ? "−" : "+"}${Math.abs(r.drop).toFixed(3)}`}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function DataReport({ exp }: { exp: Experiment }) {
  const rows = exp.report.rows ?? {};
  const splits = Object.keys(rows);
  const classes = splits.length ? Object.keys(rows[splits[0]]) : [];
  const cap = exp.report.cap as { cap?: number | null; before?: number; after?: number } | undefined;
  return (
    <section className="card">
      <h2 className="mb-3 text-lg font-semibold">Data used</h2>
      {splits.length === 0 ? (
        <p className="text-sm text-slate-500">Appears when the data has been loaded.</p>
      ) : (
        <div className="space-y-4 text-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-1 pr-3">Class</th>
                  {splits.map((s) => (
                    <th key={s} className="py-1 pr-3 text-right">{s.replace(/_/g, " ")}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {classes.map((c) => (
                  <tr key={c} className="border-t border-slate-100 dark:border-slate-800">
                    <td className="py-1 pr-3">{c}</td>
                    {splits.map((s) => (
                      <td key={s} className="py-1 pr-3 text-right tabular-nums">{formatNumber(rows[s][c])}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-slate-500">
            Validation: {exp.report.validation}.
            {cap?.cap ? ` Benign cap ${formatNumber(cap.cap)} on fit rows (${formatNumber(cap.before)} → ${formatNumber(cap.after)}).` : ""}
            {exp.report.tld_risk ? ` tld_risk: ${exp.report.tld_risk}.` : ""}
          </p>
          {(exp.report.checks ?? []).length > 0 && (
            <ul className="space-y-1">
              {exp.report.checks!.map((c) => (
                <li key={c.id} className="flex gap-2">
                  {c.passed ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-green-600" aria-label="passed" />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0 text-red-600" aria-label="failed" />
                  )}
                  <span>
                    {c.name}: <strong className="tabular-nums">{formatNumber(c.value)}</strong>
                    <span className="block text-xs text-slate-500">{c.explanation}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
