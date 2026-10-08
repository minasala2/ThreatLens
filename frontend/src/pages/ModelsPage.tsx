import { CheckCircle2, FileText, Power, SlidersHorizontal, Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import type { ModelRecord, Slot } from "../api/types";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { JobProgress } from "../components/datasets/JobProgress";
import { ThresholdTuner } from "../components/models/ThresholdTuner";
import { useJob } from "../hooks/useJobs";
import { useActivateModel, useEligibleRuns, useModel, useModels, useRefreshModels, useRegisterRun } from "../hooks/useModels";
import { fmt3 } from "../lib/charts";
import { formatBytes, formatDateTime } from "../lib/format";
import { toast } from "../lib/toast";

const SLOT_LABELS: Record<Slot, string> = {
  network_supervised: "Network (4 classes)",
  phishing_url: "Phishing URL",
  network_anomaly: "Network anomaly (optional)",
};
const TASK_LABELS: Record<string, string> = { network: "Network", phishing_url: "URL" };
const VARIANT_SHORT: Record<string, string> = { all: "", without_subdomain_count: " · no subdomain_count" };

/**
 * Models page (hackathon scope): register a finished run (copy + checks, no retraining), activate
 * one model per slot (smoke test first), read the model card, tune the URL threshold on validation.
 */
export function ModelsPage() {
  const models = useModels();
  const runs = useEligibleRuns();
  const register = useRegisterRun();
  const activate = useActivateModel();
  const refresh = useRefreshModels();
  const [runId, setRunId] = useState<number | null>(null);
  const [jobId, setJobId] = useState<number | null>(null);
  const job = useJob(jobId);
  const [cardId, setCardId] = useState<number | null>(null);
  const [tuning, setTuning] = useState<ModelRecord | null>(null);

  // When the registration job ends, refresh the table (or say why it failed).
  useEffect(() => {
    const j = job.data;
    if (!j || j.id !== jobId) return;
    if (j.status === "succeeded") {
      refresh();
      toast.success("Model registered. Activate it to use it for detection.");
      setJobId(null);
      setRunId(null);
    } else if (j.status === "failed" || j.status === "cancelled") {
      toast.error(j.error ?? `Registration ${j.status}.`);
      refresh();
      setJobId(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job.data?.status, jobId]);

  const onRegister = () => {
    if (runId === null) return;
    register.mutate({ runId }, { onSuccess: (s) => setJobId(s.job_id), onError: (e) => toast.error(e.message) });
  };
  const onActivate = (m: ModelRecord) =>
    activate.mutate(m.id, {
      onSuccess: (r) => toast.success(`${m.name} is now active (${SLOT_LABELS[m.slot]}); smoke test passed on ${r.smoke_rows_checked} test rows.`),
      onError: (e) => toast.error(e.message),
    });

  const active = (slot: Slot) => models.data?.find((m) => m.slot === slot && m.is_active);
  const chosen = runs.data?.find((r) => r.run_id === runId);

  return (
    <>
      <PageHeader
        title="Models"
        description="Register a trained run, activate one model per slot, and tune the phishing threshold."
        help="Registering copies the run's model (no retraining) and proves the copy reproduces the run's test confusion matrix. Activation re-scores 100 saved test rows first; if anything differs, the old model stays active. The Phishing Scanner and Network Analyzer always use the active model of their slot."
      />

      <div className="mb-6 grid gap-4 md:grid-cols-3">
        {(["phishing_url", "network_supervised", "network_anomaly"] as Slot[]).map((slot) => {
          const m = active(slot);
          return (
            <section key={slot} className="card">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">{SLOT_LABELS[slot]}</p>
              {m ? (
                <p className="mt-1 flex items-center gap-2 text-sm font-medium">
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" aria-hidden /> {m.name}
                </p>
              ) : (
                <p className="mt-1 text-sm text-slate-500">No active model</p>
              )}
              {m && (
                <p className="mt-1 text-xs text-slate-500">
                  Test macro-F1 {fmt3(m.test_macro_f1)}
                  {m.threshold !== null && <> · threshold {m.threshold.toFixed(4)}</>} · since {formatDateTime(m.activated_at)}
                </p>
              )}
            </section>
          );
        })}
      </div>

      <section className="card mb-6">
        <h2 className="mb-3 text-lg font-semibold">Register a trained run</h2>
        <div className="flex flex-wrap items-end gap-3">
          <select
            className="input-field max-w-2xl flex-1"
            value={runId ?? ""}
            onChange={(e) => setRunId(e.target.value ? Number(e.target.value) : null)}
            disabled={jobId !== null}
          >
            <option value="">Select a finished run...</option>
            {runs.data?.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                Run #{r.run_id} · {TASK_LABELS[r.task]} · {r.algorithm_label}
                {VARIANT_SHORT[r.variant] ?? ` · ${r.variant}`} · macro-F1 {fmt3(r.test_macro_f1)} · {formatBytes(r.size_bytes)}
              </option>
            ))}
          </select>
          <button type="button" className="btn-primary" disabled={runId === null || register.isPending || jobId !== null} onClick={onRegister}>
            <Upload className="h-4 w-4" aria-hidden /> Register
          </button>
        </div>
        {chosen && (
          <p className="mt-2 text-xs text-slate-500">
            {chosen.experiment_name} · goes to slot <strong>{SLOT_LABELS[chosen.slot]}</strong>
            {(chosen.size_bytes ?? 0) > 50 * 1024 ** 2 && " · large model: slower to load in the scanner"}
          </p>
        )}
        {runs.data?.length === 0 && <p className="mt-2 text-sm text-slate-500">Every finished run is registered already.</p>}
        {jobId !== null && (
          <div className="mt-4">
            <JobProgress jobId={jobId} title="Registering" />
          </div>
        )}
      </section>

      <section className="card overflow-x-auto">
        <h2 className="mb-3 text-lg font-semibold">Registry</h2>
        {models.isLoading && <p className="text-sm text-slate-500">Loading...</p>}
        {models.data?.length === 0 && <p className="text-sm text-slate-500">No registered models yet.</p>}
        {(models.data?.length ?? 0) > 0 && (
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Name</th>
                <th className="py-2 pr-3">Task</th>
                <th className="py-2 pr-3">Run</th>
                <th className="py-2 pr-3 text-right">Test macro-F1</th>
                <th className="py-2 pr-3 text-right">Size</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-700">
              {models.data!.map((m) => {
                const honest = m.metrics_summary.test_macro_f1_without_free_hosting;
                return (
                  <tr key={m.id}>
                    <td className="py-2 pr-3 font-medium">{m.name}</td>
                    <td className="py-2 pr-3">{SLOT_LABELS[m.slot]}</td>
                    <td className="py-2 pr-3">
                      {m.run_id !== null ? (
                        <Link to={`/training/runs/${m.run_id}`} className="text-indigo-600 hover:underline dark:text-indigo-400">#{m.run_id}</Link>
                      ) : (
                        "deleted"
                      )}
                    </td>
                    <td className="py-2 pr-3 text-right tabular-nums">
                      {fmt3(m.test_macro_f1)}
                      {honest && (
                        <span className="block text-xs text-slate-500" title={`Without ${honest.groups_removed.join(", ")}`}>
                          {fmt3(honest.macro_f1)} without free hosting
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-right tabular-nums">{formatBytes(m.size_bytes)}</td>
                    <td className="py-2 pr-3 text-xs">{formatDateTime(m.created_at)}</td>
                    <td className="py-2 pr-3">
                      {m.is_active ? (
                        <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-xs font-semibold text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300">
                          Active
                        </span>
                      ) : (
                        <span className="text-xs text-slate-500">Inactive</span>
                      )}
                    </td>
                    <td className="py-2">
                      <div className="flex flex-wrap gap-2">
                        {!m.is_active && (
                          <button type="button" className="btn-primary px-2 py-1 text-xs" disabled={activate.isPending} onClick={() => onActivate(m)}>
                            <Power className="h-3 w-3" aria-hidden /> {activate.isPending && activate.variables === m.id ? "Checking..." : "Activate"}
                          </button>
                        )}
                        <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => setCardId(m.id)}>
                          <FileText className="h-3 w-3" aria-hidden /> Card
                        </button>
                        {m.slot === "phishing_url" && (
                          <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => setTuning(m)}>
                            <SlidersHorizontal className="h-3 w-3" aria-hidden /> Threshold
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {cardId !== null && <CardModal id={cardId} onClose={() => setCardId(null)} />}
      {tuning && (
        <Modal title={`Threshold: ${tuning.name}`} onClose={() => setTuning(null)} wide>
          <ThresholdTuner model={tuning} />
        </Modal>
      )}
    </>
  );
}

/** The model card (MODEL_CARD.md) as plain text: it is written to be readable without rendering. */
function CardModal({ id, onClose }: { id: number; onClose: () => void }) {
  const model = useModel(id);
  return (
    <Modal title="Model card" onClose={onClose} wide>
      {model.isLoading && <p className="text-sm text-slate-500">Loading...</p>}
      {model.error && <p className="text-sm text-red-600">{model.error.message}</p>}
      {model.data && (
        <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap rounded-lg bg-slate-50 p-4 font-mono text-xs leading-relaxed dark:bg-slate-900">
          {model.data.card}
        </pre>
      )}
    </Modal>
  );
}
