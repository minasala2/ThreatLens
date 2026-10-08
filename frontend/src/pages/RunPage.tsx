import { ArrowLeft, Info } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import type { Run, SplitMetrics } from "../api/types";
import { JobStatusBadge } from "../components/JobStatusBadge";
import { PageHeader } from "../components/PageHeader";
import { ConfusionMatrix } from "../components/training/ConfusionMatrix";
import { CurveChart } from "../components/training/CurveChart";
import { HBarChart } from "../components/training/HBarChart";
import { LogPanel } from "../components/training/LogPanel";
import { MetricCard } from "../components/training/MetricCard";
import { useJob } from "../hooks/useJobs";
import { useRun } from "../hooks/useTraining";
import { fmt3, fmtPct } from "../lib/charts";
import { formatBytes, formatNumber } from "../lib/format";
import { VARIANT_LABELS } from "./ExperimentPage";

/** One trained model: metrics, confusion matrix, curves, feature importance, settings and its log. */
export function RunPage() {
  const id = Number(useParams().id);
  const run = useRun(id);
  if (run.isLoading) return <p className="text-sm text-slate-500">Loading run...</p>;
  if (run.error || !run.data) return <p className="text-sm text-red-600">{run.error?.message ?? "Run not found."}</p>;
  const r = run.data;
  const test = r.metrics.test;

  return (
    <>
      <Link to={`/training/experiments/${r.experiment_id}`} className="mb-3 inline-flex items-center gap-1 text-sm text-indigo-600 hover:underline dark:text-indigo-400">
        <ArrowLeft className="h-4 w-4" aria-hidden /> Experiment #{r.experiment_id}
      </Link>
      <PageHeader
        title={`Run #${r.id}: ${r.algorithm_label}`}
        description={`${r.experiment_name} · ${r.n_features} features (${VARIANT_LABELS[r.variant] ?? r.variant}) · seed ${r.settings.seed}`}
        help="Every number on this page is computed on the TEST split, once, after the model and its threshold were frozen, unless it says 'validation' or 'fit'."
      />
      <div className="mb-4 flex items-center gap-2">
        <JobStatusBadge status={r.status} />
        {r.error && <span className="text-sm text-red-600">{r.error}</span>}
      </div>
      {test ? <RunResults run={r} test={test} /> : <p className="text-sm text-slate-500">Results appear when the run has finished.</p>}
      <RunLog run={r} />
    </>
  );
}

function RunResults({ run, test }: { run: Run; test: SplitMetrics }) {
  const m = run.metrics;
  const anomaly = run.kind === "anomaly";
  const classes = test.confusion.labels;
  const [curve, setCurve] = useState<"pr" | "roc">("pr");

  return (
    <>
      {anomaly && (
        <p className="mb-4 flex gap-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
          <Info className="h-4 w-4 shrink-0" aria-hidden />
          <span>
            Isolation Forest learned Benign traffic only and answers <strong>Benign vs Attack</strong>. Its macro-F1 is over these 2 classes, so
            compare it with the detection rates below, not with the 4-class models.
          </span>
        </p>
      )}

      <section className="mb-6 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <MetricCard label="Macro-F1 (test)" value={fmt3(test.macro_f1)} hint="plain average of the class F1s" emphasis />
        <MetricCard label="Weighted-F1" value={fmt3(test.weighted_f1)} hint="weighted by class size" />
        <MetricCard label="Accuracy (secondary)" value={fmt3(test.accuracy)} hint="dominated by the biggest class" />
        <MetricCard label={anomaly ? "PR-AUC (Attack)" : run.classes.length === 2 ? "PR-AUC (phishing)" : "PR-AUC (macro)"} value={fmt3(test.pr_auc)} />
        <MetricCard label={anomaly ? "ROC-AUC (Attack)" : run.classes.length === 2 ? "ROC-AUC (phishing)" : "ROC-AUC (macro, OvR)"} value={fmt3(test.roc_auc)} />
        <MetricCard label="Test rows" value={formatNumber(test.rows)} hint="never sampled" />
        <MetricCard label="Fit / validation macro-F1" value={`${fmt3(m.fit_macro_f1)} / ${fmt3(m.validation?.macro_f1)}`} hint="fit ≫ validation = overfitting" />
        <MetricCard label="Threshold" value={run.threshold === null ? "argmax" : run.threshold.toFixed(4)} hint={m.threshold_rule ?? (run.threshold === null ? "highest probability wins" : "F1-best on validation")} />
        <MetricCard label="Training time" value={`${m.train_seconds?.toFixed(1) ?? "-"} s`} />
        <MetricCard label="Inference" value={`${m.inference_ms_per_1000?.toFixed(2) ?? "-"} ms`} hint="per 1,000 rows" />
        <MetricCard label="Model size" value={formatBytes(m.model_size_bytes)} hint="joblib, compressed" />
        {m.extra_test && (
          <MetricCard label={`Extra test: ${m.extra_test.name}`} value={fmtPct(m.extra_test.recall)} hint={`recall, ${m.extra_test.caught}/${m.extra_test.rows} hosts (phishing-only)`} />
        )}
      </section>

      <section className="card mb-6">
        <h2 className="mb-3 text-lg font-semibold">Per class (test)</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-1 pr-3">Class</th>
                <th className="py-1 pr-3 text-right">Precision</th>
                <th className="py-1 pr-3 text-right">Recall</th>
                <th className="py-1 pr-3 text-right">F1</th>
                <th className="py-1 pr-3 text-right">Support</th>
                <th className="py-1 pr-3 text-right">PR-AUC</th>
                <th className="py-1 text-right">ROC-AUC</th>
              </tr>
            </thead>
            <tbody>
              {test.per_class.map((c) => (
                <tr key={c.class} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="py-1 pr-3">{c.class}</td>
                  <td className="py-1 pr-3 text-right tabular-nums">{fmt3(c.precision)}</td>
                  <td className="py-1 pr-3 text-right tabular-nums">{fmt3(c.recall)}</td>
                  <td className="py-1 pr-3 text-right font-semibold tabular-nums">{fmt3(c.f1)}</td>
                  <td className="py-1 pr-3 text-right tabular-nums">{formatNumber(c.support)}</td>
                  <td className="py-1 pr-3 text-right tabular-nums">{fmt3(c.pr_auc)}</td>
                  <td className="py-1 text-right tabular-nums">{fmt3(c.roc_auc)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-xs text-slate-500">Precision: of the rows called this class, the share that really are. Recall: of the rows that really are this class, the share found.</p>
      </section>

      <div className="mb-6 grid gap-6 xl:grid-cols-2">
        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">Confusion matrix (test)</h2>
          <ConfusionMatrix confusion={test.confusion} />
        </section>
        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">F1 per class (test)</h2>
          <HBarChart data={test.per_class.map((c) => ({ name: c.class, value: c.f1, note: `n=${c.support.toLocaleString()}` }))} max={1} format={(v) => v.toFixed(3)} valueLabel="F1" labelWidth={110} />
        </section>
      </div>

      {m.detection_by_class && (
        <section className="card mb-6">
          <h2 className="mb-1 text-lg font-semibold">Flagged share per original class (test)</h2>
          <p className="mb-3 text-sm text-slate-500">
            For an attack class this is its detection rate. For Benign it is the false-alarm rate (the budget was set on validation).
          </p>
          <HBarChart
            data={m.detection_by_class.filter((d) => d.rate !== null).map((d) => ({ name: d.class === "Benign" ? "Benign (false alarms)" : d.class, value: d.rate!, note: `${d.flagged.toLocaleString()} of ${d.rows.toLocaleString()}` }))}
            max={1}
            format={(v) => fmtPct(v)}
            valueLabel="Flagged"
            labelWidth={150}
          />
        </section>
      )}

      {test.curves && (
        <section className="card mb-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-semibold">{curve === "pr" ? "Precision-recall curves" : "ROC curves"} (test, one-vs-rest)</h2>
            <div className="flex gap-3 text-sm">
              <label className="flex items-center gap-1"><input type="radio" name="curve" checked={curve === "pr"} onChange={() => setCurve("pr")} /> Precision-recall</label>
              <label className="flex items-center gap-1"><input type="radio" name="curve" checked={curve === "roc"} onChange={() => setCurve("roc")} /> ROC</label>
            </div>
          </div>
          <CurveChart metrics={test} kind={curve} classes={classes} />
          <p className="mt-2 text-xs text-slate-500">
            {curve === "pr"
              ? "Precision-recall is the stricter view for rare classes: when a class is a tiny share of the rows, a few hundred false alarms already pull its precision down."
              : `ROC can look good easily when one class dominates: a 1 % false-positive rate on ${formatNumber(test.rows)} test rows is still thousands of false alarms. Read it together with PR.`}
          </p>
        </section>
      )}

      {(m.feature_importance?.length ?? 0) > 0 && (
        <section className="card mb-6">
          <h2 className="mb-1 text-lg font-semibold">Feature importance (top 20)</h2>
          <p className="mb-3 text-sm text-slate-500">
            {run.algorithm === "logreg" ? "Mean absolute weight (inputs are standardised)." : run.algorithm === "xgboost" ? "Total gain per feature." : "Mean decrease in impurity."} Share of the total; it explains this model, not causes.
          </p>
          <HBarChart data={m.feature_importance!.slice(0, 20).map((f) => ({ name: f.feature, value: f.importance }))} format={(v) => fmtPct(v)} valueLabel="Share" labelWidth={200} />
        </section>
      )}

      <section className="card mb-6">
        <h2 className="mb-3 text-lg font-semibold">Hyperparameters and model file</h2>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[200px_1fr]">
          {Object.entries(run.params).map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-mono text-slate-500">{k}</dt>
              <dd className="font-mono">{v === null ? "None" : String(v)}</dd>
            </div>
          ))}
          <dt className="text-slate-500">Imbalance</dt>
          <dd>{anomaly ? "not used (Benign-only training)" : run.settings.imbalance}</dd>
          <dt className="text-slate-500">Model folder</dt>
          <dd className="break-all font-mono text-xs">{run.artifacts_path}</dd>
        </dl>
        <details className="mt-3 text-sm">
          <summary className="cursor-pointer text-slate-500">Feature list ({run.feature_names.length}, in model order)</summary>
          <p className="mt-2 font-mono text-xs">{run.feature_names.join(", ")}</p>
        </details>
      </section>
    </>
  );
}

/** This run's part of the experiment log (from "--- Run #id" to the next run). */
function RunLog({ run }: { run: Run }) {
  const job = useJob(run.job_id);
  const lines = (job.data?.logs ?? "").split("\n");
  const start = lines.findIndex((l) => l.includes(`--- Run #${run.id} `));
  const end = start < 0 ? -1 : lines.findIndex((l, i) => i > start && l.includes("--- Run #"));
  const text = start < 0 ? "" : lines.slice(start, end < 0 ? undefined : end).join("\n");
  return (
    <section className="card">
      <h2 className="mb-3 text-lg font-semibold">Log</h2>
      <LogPanel text={text} />
    </section>
  );
}
