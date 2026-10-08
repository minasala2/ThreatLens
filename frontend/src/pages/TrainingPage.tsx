import { AlertTriangle, ArrowLeft, ArrowRight, Check, Play, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import type { AlgorithmId, ExperimentIn, ExperimentSummary, TrainableFeatureSet, TrainingOptions } from "../api/types";
import { JobStatusBadge } from "../components/JobStatusBadge";
import { PageHeader } from "../components/PageHeader";
import { useExperiments, useStartExperiment, useTrainingOptions } from "../hooks/useTraining";
import { fmt3 } from "../lib/charts";
import { formatDateTime, formatNumber } from "../lib/format";
import { toast } from "../lib/toast";

const TASK_LABELS: Record<string, string> = { network: "Network flows", phishing_url: "Phishing URLs" };
const STEPS = ["Feature set", "Algorithms", "Settings", "Review and start"];

/**
 * Training Studio, step 1-4 wizard plus the list of past experiments.
 * Starting an experiment opens its page, where the runs train one after another.
 */
export function TrainingPage() {
  const options = useTrainingOptions();
  const experiments = useExperiments();

  return (
    <>
      <PageHeader
        title="Training"
        description="Train and compare algorithms on a feature set. Every model is evaluated once on the untouched test split."
        help="Validation is carved from the training split (time-ordered for network flows, whole domains for URLs). Thresholds and comparisons use validation; the test split is read only after a model is frozen, so its score is an honest estimate."
      />
      {options.isLoading && <p className="text-sm text-slate-500">Loading options...</p>}
      {options.error && <p className="text-sm text-red-600">{options.error.message}</p>}
      {options.data && <Wizard options={options.data} />}

      <section className="card mt-6">
        <h2 className="mb-3 text-lg font-semibold">Experiments</h2>
        {experiments.data?.length === 0 && <p className="text-sm text-slate-500">No experiments yet: use the wizard above to train your first models.</p>}
        {(experiments.data?.length ?? 0) > 0 && <ExperimentTable rows={experiments.data!} />}
      </section>
    </>
  );
}

// ----- wizard ----------------------------------------------------------------------------------
function Wizard({ options }: { options: TrainingOptions }) {
  const navigate = useNavigate();
  const start = useStartExperiment();
  const [step, setStep] = useState(0);
  const [fsId, setFsId] = useState<number | null>(options.feature_sets[0]?.id ?? null);
  const [algorithms, setAlgorithms] = useState<AlgorithmId[]>([]);
  const [imbalance, setImbalance] = useState(options.defaults.imbalance);
  const [seed, setSeed] = useState(options.defaults.seed);
  const [capOn, setCapOn] = useState(true);
  const [cap, setCap] = useState(options.defaults.benign_cap);
  const [ablation, setAblation] = useState(true);
  const [percentile, setPercentile] = useState(options.defaults.anomaly_percentile);

  const fs = options.feature_sets.find((f) => f.id === fsId) ?? null;
  const available = useMemo(() => options.algorithms.filter((a) => fs && a.tasks.includes(fs.task)), [options, fs]);
  const network = fs?.task === "network";
  const hasAnomaly = algorithms.includes("isolation_forest");
  const doAblation = !network && ablation && !!fs?.ablation_available;
  const runCount = algorithms.length * (doAblation ? 2 : 1);

  // A new feature set: pre-select its classifiers (the usual comparison) and drop invalid choices.
  useEffect(() => {
    setAlgorithms(available.filter((a) => a.kind === "classifier").map((a) => a.id));
  }, [available]);

  const toggle = (id: AlgorithmId) =>
    setAlgorithms((prev) => (prev.includes(id) ? prev.filter((a) => a !== id) : [...prev, id]));

  const canNext = [fs !== null, algorithms.length > 0, seed >= 0 && (!capOn || cap >= 1000), true][step];

  const submit = () => {
    if (!fs) return;
    // Keep the algorithms in the catalogue order, so runs always appear in the same order.
    const ordered = available.map((a) => a.id).filter((id) => algorithms.includes(id));
    const body: ExperimentIn = {
      feature_set_id: fs.id,
      algorithms: ordered,
      imbalance,
      benign_cap: network && capOn ? cap : null,
      seed,
      ablation: doAblation,
      anomaly_percentile: percentile,
    };
    start.mutate(body, {
      onSuccess: (s) => {
        toast.success("Training started.");
        navigate(`/training/experiments/${s.experiment_id}`);
      },
      onError: (err) => toast.error(err.message),
    });
  };

  if (options.feature_sets.length === 0) {
    return (
      <section className="card text-sm text-slate-500">
        No feature set yet. Build one on the <Link to="/features" className="text-indigo-600 underline">Features</Link> page first.
      </section>
    );
  }

  return (
    <section className="card">
      <ol className="mb-5 flex flex-wrap gap-2" aria-label="Wizard steps">
        {STEPS.map((label, i) => (
          <li key={label}>
            <button
              type="button"
              disabled={i > step}
              onClick={() => setStep(i)}
              aria-current={i === step ? "step" : undefined}
              className={`flex items-center gap-2 rounded-full px-3 py-1 text-sm ${
                i === step
                  ? "bg-indigo-600 text-white"
                  : i < step
                    ? "bg-indigo-50 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300"
                    : "bg-slate-100 text-slate-500 dark:bg-slate-800"
              }`}
            >
              {i < step ? <Check className="h-3.5 w-3.5" aria-hidden /> : <span className="text-xs">{i + 1}</span>}
              {label}
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && (
        <fieldset className="space-y-2">
          <legend className="mb-2 text-sm font-semibold">Which feature set should the models learn from?</legend>
          {options.feature_sets.map((f) => (
            <FeatureSetOption key={f.id} fs={f} checked={f.id === fsId} onChange={() => setFsId(f.id)} />
          ))}
        </fieldset>
      )}

      {step === 1 && fs && (
        <fieldset className="space-y-2">
          <legend className="mb-2 text-sm font-semibold">Algorithms for {TASK_LABELS[fs.task]} (each one becomes a run)</legend>
          {available.map((a) => (
            <label key={a.id} className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-3 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50">
              <input type="checkbox" className="mt-1" checked={algorithms.includes(a.id)} onChange={() => toggle(a.id)} />
              <span>
                <span className="font-medium">{a.label}</span>
                {a.kind === "anomaly" && <span className="ml-2 rounded bg-amber-100 px-1.5 text-xs text-amber-800 dark:bg-amber-950 dark:text-amber-300">anomaly detector</span>}
                <span className="block text-sm text-slate-500">{a.description}</span>
                <span className="block font-mono text-xs text-slate-400">
                  {Object.entries(a.params).map(([k, v]) => `${k}=${v === null ? "None" : String(v)}`).join(", ")}
                  {a.scaled ? ", StandardScaler" : ""}
                </span>
              </span>
            </label>
          ))}
          <p className="text-xs text-slate-500">Hyperparameters are the BUILD_PLAN defaults (Appendix D). Quick search and manual tuning are postponed (hackathon mode).</p>
        </fieldset>
      )}

      {step === 2 && fs && (
        <div className="grid gap-5 md:grid-cols-2">
          <fieldset>
            <legend className="mb-1 text-sm font-semibold">Class imbalance</legend>
            {(["class_weights", "none"] as const).map((v) => (
              <label key={v} className="flex items-center gap-2 text-sm">
                <input type="radio" name="imbalance" checked={imbalance === v} onChange={() => setImbalance(v)} />
                {v === "class_weights" ? "Class weights (recommended)" : "None"}
              </label>
            ))}
            <p className="mt-1 text-xs text-slate-500">Class weights make a mistake on a rare class (PortScan) cost more, so the model cannot ignore it.</p>
            {imbalance === "none" && (
              <Warning>Without class weights the rare classes (BruteForce, PortScan) are easy to ignore: expect lower recall for them and a lower macro-F1.</Warning>
            )}
          </fieldset>

          <div>
            <label className="text-sm font-semibold" htmlFor="seed">Random seed</label>
            <input id="seed" type="number" min={0} className="input-field mt-1 w-40" value={seed} onChange={(e) => setSeed(Number(e.target.value))} />
            <p className="mt-1 text-xs text-slate-500">The same seed and settings give the same metrics again (reproducibility).</p>
          </div>

          {network && (
            <fieldset>
              <legend className="mb-1 text-sm font-semibold">Sample cap (Benign rows used for fitting)</legend>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={capOn} onChange={(e) => setCapOn(e.target.checked)} /> Cap Benign at
                <input type="number" min={1000} step={10000} className="input-field w-32" disabled={!capOn} value={cap} onChange={(e) => setCap(Number(e.target.value))} /> rows
              </label>
              <p className="mt-1 text-xs text-slate-500">
                Only Benign rows of the <strong>fit</strong> part are sampled (spread over the days). Every attack row is kept; validation and test are never sampled.
              </p>
              {!capOn && <Warning>No cap: about 1.1 million Benign rows are used. Training takes several times longer and needs more memory (8 GB laptops may struggle).</Warning>}
            </fieldset>
          )}

          {!network && fs.ablation_available && (
            <fieldset>
              <legend className="mb-1 text-sm font-semibold">Ablation</legend>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={ablation} onChange={(e) => setAblation(e.target.checked)} />
                Also train each algorithm without <code>subdomain_count</code>
              </label>
              <p className="mt-1 text-xs text-slate-500">
                In PhiUSIIL almost only phishing hosts have subdomains, so this feature may be a dataset shortcut. The experiment page shows how much macro-F1 drops without it.
              </p>
            </fieldset>
          )}

          {hasAnomaly && (
            <div>
              <label className="text-sm font-semibold" htmlFor="pct">Isolation Forest alarm threshold (percentile)</label>
              <input id="pct" type="number" min={90} max={99.99} step={0.5} className="input-field mt-1 w-32" value={percentile} onChange={(e) => setPercentile(Number(e.target.value))} />
              <p className="mt-1 text-xs text-slate-500">
                The alarm fires above this percentile of the validation Benign scores: 99 means about 1 % of normal traffic raises a false alarm.
              </p>
            </div>
          )}

          <div className="md:col-span-2 rounded-lg bg-green-50 p-3 text-sm text-green-900 dark:bg-green-950 dark:text-green-200">
            <p className="flex items-center gap-2 font-semibold"><ShieldCheck className="h-4 w-4" aria-hidden /> Leakage protections (always on)</p>
            <ul className="mt-1 list-disc pl-6 text-xs">
              <li>Imputer and scaler are fitted inside the model Pipeline on the fit rows only.</li>
              <li>Validation comes from the training split: {network ? "the latest 15 % of each attack/day group (time order)" : "whole registered domains (no domain in both parts)"}.</li>
              <li>The test split is read only after the model and its threshold are frozen, and is scored once, in full.</li>
              {!network && <li>tld_risk is re-fitted on the fit rows only, so validation labels never leak into features.</li>}
            </ul>
          </div>
        </div>
      )}

      {step === 3 && fs && (
        <div className="space-y-3 text-sm">
          <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-[180px_1fr]">
            <dt className="text-slate-500">Feature set</dt>
            <dd>#{fs.id} {fs.dataset_name} · {fs.version_tag} · {fs.tag} ({fs.n_features} features)</dd>
            <dt className="text-slate-500">Classes</dt>
            <dd>{fs.classes.join(", ")}</dd>
            <dt className="text-slate-500">Algorithms</dt>
            <dd>{available.filter((a) => algorithms.includes(a.id)).map((a) => a.label).join(", ")}</dd>
            <dt className="text-slate-500">Imbalance</dt>
            <dd>{imbalance === "class_weights" ? "class weights" : "none"}{hasAnomaly ? " (Isolation Forest ignores it: it learns Benign only)" : ""}</dd>
            {network && (<><dt className="text-slate-500">Benign cap (fit rows)</dt><dd>{capOn ? formatNumber(cap) : "no cap"}</dd></>)}
            {!network && (<><dt className="text-slate-500">Ablation</dt><dd>{doAblation ? "with and without subdomain_count" : "off"}</dd></>)}
            {hasAnomaly && (<><dt className="text-slate-500">Anomaly threshold</dt><dd>{percentile}th percentile of validation Benign</dd></>)}
            <dt className="text-slate-500">Seed</dt>
            <dd>{seed}</dd>
            <dt className="text-slate-500">Runs</dt>
            <dd><strong>{runCount}</strong>, trained one after another</dd>
          </dl>
          <p className="text-xs text-slate-500">
            {network
              ? "With the 300,000 cap: about 1 minute for Logistic Regression and 20-30 s each for Random Forest, XGBoost and Isolation Forest on this laptop."
              : "URL runs take a few seconds each."}
          </p>
        </div>
      )}

      <div className="mt-6 flex justify-between">
        <button type="button" className="btn-secondary" disabled={step === 0} onClick={() => setStep(step - 1)}>
          <ArrowLeft className="h-4 w-4" aria-hidden /> Back
        </button>
        {step < 3 ? (
          <button type="button" className="btn-primary" disabled={!canNext} onClick={() => setStep(step + 1)}>
            Next <ArrowRight className="h-4 w-4" aria-hidden />
          </button>
        ) : (
          <button type="button" className="btn-primary" disabled={start.isPending || runCount === 0} onClick={submit}>
            <Play className="h-4 w-4" aria-hidden /> Start training ({runCount} runs)
          </button>
        )}
      </div>
    </section>
  );
}

function FeatureSetOption({ fs, checked, onChange }: { fs: TrainableFeatureSet; checked: boolean; onChange: () => void }) {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-3 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50">
      <input type="radio" name="fs" className="mt-1" checked={checked} onChange={onChange} />
      <span className="text-sm">
        <span className="font-medium">#{fs.id} {fs.dataset_name}</span> · {fs.version_tag} · {fs.tag}
        <span className="block text-slate-500">
          {TASK_LABELS[fs.task]} · {fs.n_features} features · classes: {fs.classes.join(", ")}
          {fs.has_extra_test && " · has an extra test set"}
        </span>
      </span>
    </label>
  );
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <p className="mt-2 flex gap-2 rounded-lg bg-amber-50 p-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200">
      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden /> <span>{children}</span>
    </p>
  );
}

// ----- experiment list ---------------------------------------------------------------------------
function ExperimentTable({ rows }: { rows: ExperimentSummary[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th className="py-2 pr-3">#</th>
            <th className="py-2 pr-3">Name</th>
            <th className="py-2 pr-3">Data</th>
            <th className="py-2 pr-3">Runs</th>
            <th className="py-2 pr-3 text-right">Best test macro-F1</th>
            <th className="py-2 pr-3">Status</th>
            <th className="py-2">Started</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e) => {
            const scored = e.runs.filter((r) => r.macro_f1 !== null && r.kind === "classifier");
            const best = scored.length ? scored.reduce((a, b) => (b.macro_f1! > a.macro_f1! ? b : a)) : null;
            return (
              <tr key={e.id} className="border-t border-slate-100 dark:border-slate-800">
                <td className="py-2 pr-3 tabular-nums">{e.id}</td>
                <td className="py-2 pr-3">
                  <Link to={`/training/experiments/${e.id}`} className="text-indigo-600 hover:underline dark:text-indigo-400">{e.name}</Link>
                </td>
                <td className="py-2 pr-3 text-slate-500">{e.dataset_name} · {e.feature_set_tag}</td>
                <td className="py-2 pr-3 tabular-nums">{e.runs.filter((r) => r.status === "succeeded").length}/{e.runs.length}</td>
                <td className="py-2 pr-3 text-right tabular-nums">{best ? `${fmt3(best.macro_f1)} (${best.algorithm_label})` : "-"}</td>
                <td className="py-2 pr-3">{e.job_status && <JobStatusBadge status={e.job_status} />}</td>
                <td className="py-2 text-slate-500">{formatDateTime(e.created_at)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
