import { Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { DATASET_BUSY, type CleaningReport, type Recipe } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { CleaningReportView } from "../components/cleaning/CleaningReportView";
import { TYPE_LABELS } from "../components/datasets/DatasetStatusBadge";
import { JobProgress } from "../components/datasets/JobProgress";
import { useRecipes, useRunCleaning } from "../hooks/useCleaning";
import { useDataset, useDatasets } from "../hooks/useDatasets";
import { useJob } from "../hooks/useJobs";
import { formatBytes, formatDateTime, formatNumber } from "../lib/format";
import { toast } from "../lib/toast";

// Types the hackathon recipes cover. E-mail text cleaning is paused.
const CLEANABLE = ["network_flow", "phishing_url"];

const SPLIT_TEXT: Record<string, string> = {
  temporal_per_label_file:
    "Temporal per original label × file: inside every attack type (and each day's benign traffic), the earliest rows are train and the latest are test.",
  group_by_domain: "Grouped by registered domain: no domain appears in both train and test.",
  group_by_domain_per_class:
    "Grouped by registered domain, separately per class (keeps the phishing share equal in train and test): no domain appears in both.",
};

/**
 * Cleaning Studio, hackathon version: choose a dataset, choose a preset recipe, run it as a
 * background job, then read the report. Dataset and version live in the URL, so a refresh or a
 * link from the dataset page opens the same report.
 */
export function CleaningPage() {
  const [search, setSearch] = useSearchParams();
  const datasetId = search.get("dataset") ? Number(search.get("dataset")) : null;
  const versionId = search.get("version") ? Number(search.get("version")) : null;

  const datasets = useDatasets();
  const { data: ds } = useDataset(datasetId);
  const recipes = useRecipes(datasetId);
  const [recipeId, setRecipeId] = useState<string | null>(null);
  const run = useRunCleaning();
  const [runJobId, setRunJobId] = useState<number | null>(null);
  const runJob = useJob(runJobId);

  const choices = (datasets.data ?? []).filter((d) => CLEANABLE.includes(d.type) && d.status !== "failed");
  const recipe: Recipe | undefined =
    recipes.data?.find((r) => r.id === recipeId) ?? recipes.data?.find((r) => r.recommended) ?? recipes.data?.[0];
  const cleanVersions = useMemo(() => (ds?.versions ?? []).filter((v) => v.tag !== "v0-raw"), [ds]);
  const shown = cleanVersions.find((v) => v.id === versionId) ?? cleanVersions[0];
  const busy = ds ? DATASET_BUSY.includes(ds.status) : false;

  const select = (params: Record<string, string | null>) => {
    const next = new URLSearchParams(search);
    for (const [k, v] of Object.entries(params)) {
      if (v === null) next.delete(k);
      else next.set(k, v);
    }
    setSearch(next);
  };

  // When the job we started finishes, open its new version (or say why it failed).
  useEffect(() => {
    const job = runJob.data;
    if (!job || job.id !== runJobId) return;
    if (job.status === "succeeded") {
      const newVersion = (job.result as { version_id?: number } | null)?.version_id;
      if (newVersion) select({ version: String(newVersion) });
      toast.success("Cleaning finished. The report is below.");
      setRunJobId(null);
    } else if (job.status === "failed" || job.status === "cancelled") {
      toast.error(job.error ?? `Cleaning ${job.status}.`);
      setRunJobId(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runJob.data?.status, runJobId]);

  const start = () => {
    if (!datasetId || !recipe) return;
    run.mutate(
      { datasetId, recipeId: recipe.id },
      {
        onSuccess: (started) => setRunJobId(started.job_id),
        onError: (err) => toast.error(err.message),
      },
    );
  };

  return (
    <>
      <PageHeader
        title="Cleaning Studio"
        description="Turn a raw dataset into clean, leakage-safe train and test files."
        help="Cleaning only removes or renames data. Duplicates are removed before splitting, identifier columns (IPs, ports, Flow ID, Timestamp) are kept for correlation but never used as features, and the split keeps the test data later in time (network) or on different domains (URLs)."
      />

      <div className="mb-6 grid gap-4 lg:grid-cols-2">
        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">1. Choose a dataset</h2>
          {choices.length === 0 ? (
            <p className="text-sm text-slate-500">
              No network-flow or phishing-URL dataset yet. Add one in <Link to="/datasets" className="text-indigo-600 underline">Datasets</Link>.
            </p>
          ) : (
            <select
              className="input-field"
              value={datasetId ?? ""}
              onChange={(e) => {
                setRecipeId(null);
                select({ dataset: e.target.value || null, version: null });
              }}
            >
              <option value="">Select a dataset...</option>
              {choices.map((d) => (
                <option key={d.id} value={d.id}>
                  #{d.id} {d.name} · {TYPE_LABELS[d.type]} · {formatNumber(d.rows)} rows
                </option>
              ))}
            </select>
          )}
          {ds && (
            <p className="mt-2 text-xs text-slate-500">
              Preset {ds.preset ?? "none"} · status {ds.status} · {cleanVersions.length} cleaned version(s) ·{" "}
              <Link to={`/datasets/${ds.id}`} className="text-indigo-600 hover:underline dark:text-indigo-400">open dataset</Link>
            </p>
          )}
        </section>

        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">2. Choose a recipe</h2>
          {!datasetId && <p className="text-sm text-slate-500">Choose a dataset first.</p>}
          {recipes.data?.length === 0 && <p className="text-sm text-slate-500">No recipe fits this dataset type yet.</p>}
          <div className="space-y-2">
            {recipes.data?.map((r) => (
              <label key={r.id} className="flex cursor-pointer items-start gap-2 text-sm">
                <input type="radio" name="recipe" className="mt-1" checked={recipe?.id === r.id} onChange={() => setRecipeId(r.id)} />
                <span>
                  <strong>{r.name}</strong>
                  {r.recommended && <span className="ml-2 rounded bg-green-100 px-1.5 text-xs text-green-800 dark:bg-green-950 dark:text-green-300">matches preset</span>}
                  <span className="block text-xs text-slate-500">
                    {SPLIT_TEXT[r.split.strategy] ?? r.split.strategy} {Math.round(r.split.train_fraction * 100)}% train, seed {r.seed}.
                  </span>
                </span>
              </label>
            ))}
          </div>
          <button type="button" className="btn-primary mt-4" disabled={!recipe || !ds || busy || ds.status !== "ready" || run.isPending} onClick={start}>
            <Play className="h-4 w-4" aria-hidden /> Run cleaning
          </button>
          {ds && ds.status !== "ready" && !busy && <p className="mt-2 text-xs text-red-600">This dataset is {ds.status}; only ready datasets can be cleaned.</p>}
        </section>
      </div>

      {recipe?.label_map && <RecipeDetails recipe={recipe} />}

      {busy && ds?.job_id != null && (
        <section className="card mb-6">
          <JobProgress jobId={ds.job_id} title="Cleaning" />
          <p className="mt-2 text-xs text-slate-500">The full CIC-IDS2017 folder (3.1 M rows) takes about 2-3 minutes.</p>
        </section>
      )}

      {cleanVersions.length > 0 && (
        <section className="mb-4 flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">Cleaned versions:</span>
          {cleanVersions.map((v) => (
            <button
              key={v.id}
              type="button"
              onClick={() => select({ version: String(v.id) })}
              className={v.id === shown?.id ? "btn-primary px-3 py-1 text-xs" : "btn-secondary px-3 py-1 text-xs"}
              title={`${formatDateTime(v.created_at)} · ${formatBytes(v.size_bytes)}`}
            >
              {v.tag}
            </button>
          ))}
        </section>
      )}
      {shown?.report && <CleaningReportView report={shown.report as unknown as CleaningReport} />}
    </>
  );
}

/** Read-only label mapping and identifier list of a recipe (hackathon: no editor). */
function RecipeDetails({ recipe }: { recipe: Recipe }) {
  if (recipe.kind === "phishing_url") {
    return (
      <details className="card mb-6">
        <summary className="cursor-pointer text-sm font-semibold">Recipe details: label mapping and inputs</summary>
        <p className="mt-3 text-sm">
          <span className="text-slate-500">Label mapping (explicit, never guessed): </span>
          {Object.entries(recipe.label_map ?? {}).map(([raw, target]) => `${raw} → ${target}`).join(", ")}
        </p>
        <p className="mt-1 text-sm">
          <span className="text-slate-500">Reads only: </span>the URL and label columns. Precomputed columns (e.g. URLSimilarityIndex, a label leak) are never loaded.
        </p>
        <p className="mt-1 text-sm">
          <span className="text-slate-500">Keeps: </span>the hostname only (scheme, a leading “www.”, path, query and port removed), then removes duplicate and conflicting hosts.
        </p>
      </details>
    );
  }
  const groups = new Map<string, string[]>();
  for (const [label, target] of Object.entries(recipe.label_map ?? {})) {
    groups.set(target, [...(groups.get(target) ?? []), label]);
  }
  const order = ["Benign", "DoS/DDoS", "BruteForce", "PortScan", "holdout", "exclude"];
  return (
    <details className="card mb-6">
      <summary className="cursor-pointer text-sm font-semibold">Recipe details: label mapping, identifiers, timestamps</summary>
      <table className="mt-3 w-full text-sm">
        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
          {order
            .filter((t) => groups.has(t))
            .map((t) => (
              <tr key={t}>
                <td className="w-56 py-1.5 pr-3 font-semibold">{t === "holdout" ? "Hold-out (correlation scenario)" : t}</td>
                <td className="py-1.5">{groups.get(t)!.join(", ")}</td>
              </tr>
            ))}
        </tbody>
      </table>
      <p className="mt-3 text-sm">
        <span className="text-slate-500">Identifier columns (kept, never features): </span>
        {recipe.identifier_columns?.join(", ")}
      </p>
      {recipe.timestamp && (
        <p className="mt-1 text-sm">
          <span className="text-slate-500">Timestamps: </span>
          {recipe.timestamp.day_first ? "day first" : "month first"}; hours below {recipe.timestamp.pm_if_hour_below} are afternoon (+12 h);
          every time must fall in {recipe.timestamp.valid_hours[0]}:00-{recipe.timestamp.valid_hours[1]}:00.
        </p>
      )}
      <p className="mt-1 text-xs text-slate-500">
        Destination Port is an identifier on purpose: in CIC-IDS2017 each attack hits one service port, so a model would learn the port instead of the behaviour.
      </p>
    </details>
  );
}
