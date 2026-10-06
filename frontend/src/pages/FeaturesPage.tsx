import { Play } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import type { FeatureSource } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { JobProgress } from "../components/datasets/JobProgress";
import { FeatureSetView } from "../components/features/FeatureSetView";
import { useDatasets } from "../hooks/useDatasets";
import { useFeatureSet, useFeatureSets, useFeatureSources, useRefreshFeatures, useStartFeatureSet } from "../hooks/useFeatures";
import { useJob } from "../hooks/useJobs";
import { formatDateTime, formatNumber } from "../lib/format";
import { toast } from "../lib/toast";

const TASK_LABELS: Record<string, string> = { network: "Network flows", phishing_url: "Phishing URLs" };

/**
 * Features page, hackathon version: choose a cleaned version, build a feature set as a background
 * job, then read the feature list, the excluded columns with reasons and per-class statistics.
 * The chosen version and feature set live in the URL, so a refresh opens the same view.
 */
export function FeaturesPage() {
  const [search, setSearch] = useSearchParams();
  const versionId = search.get("version") ? Number(search.get("version")) : null;
  const setId = search.get("set") ? Number(search.get("set")) : null;

  const sources = useFeatureSources();
  const sets = useFeatureSets();
  const datasets = useDatasets();
  const shown = useFeatureSet(setId ?? sets.data?.[0]?.id ?? null);
  const start = useStartFeatureSet();
  const refresh = useRefreshFeatures();
  const [jobId, setJobId] = useState<number | null>(null);
  const job = useJob(jobId);
  const [extraId, setExtraId] = useState<number | null>(null);

  const source: FeatureSource | undefined = sources.data?.find((s) => s.version_id === versionId);
  const extraChoices = (datasets.data ?? []).filter(
    (d) => d.type === "phishing_url" && d.status === "ready" && d.id !== source?.dataset_id,
  );

  const select = (params: Record<string, string | null>) => {
    const next = new URLSearchParams(search);
    for (const [k, v] of Object.entries(params)) {
      if (v === null) next.delete(k);
      else next.set(k, v);
    }
    setSearch(next);
  };

  // When our job ends, open the new feature set (or say why it failed).
  useEffect(() => {
    const j = job.data;
    if (!j || j.id !== jobId) return;
    if (j.status === "succeeded") {
      const id = (j.result as { feature_set_id?: number } | null)?.feature_set_id;
      refresh();
      if (id) select({ set: String(id) });
      toast.success("Feature set built. Details are below.");
      setJobId(null);
    } else if (j.status === "failed" || j.status === "cancelled") {
      toast.error(j.error ?? `Feature building ${j.status}.`);
      setJobId(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job.data?.status, jobId]);

  const build = () => {
    if (!source) return;
    start.mutate(
      { versionId: source.version_id, extraTestDatasetId: source.task === "phishing_url" ? extraId : null },
      { onSuccess: (s) => setJobId(s.job_id), onError: (err) => toast.error(err.message) },
    );
  };

  return (
    <>
      <PageHeader
        title="Features"
        description="Turn a cleaned version into the exact, ordered list of model inputs."
        help="Everything learned here (which columns to drop, the TLD risk table) is fitted on the training split only. A feature set never changes; building again makes a new tag (fs1, fs2, ...). Training, the Network Analyzer and the Dashboard all read the feature list from here."
      />

      <div className="mb-6 grid gap-4 lg:grid-cols-2">
        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">1. Choose a cleaned version</h2>
          {sources.data?.length === 0 ? (
            <p className="text-sm text-slate-500">
              No cleaned version yet. Make one in the <Link to="/cleaning" className="text-indigo-600 underline">Cleaning Studio</Link>.
            </p>
          ) : (
            <select
              className="input-field"
              value={versionId ?? ""}
              onChange={(e) => {
                setExtraId(null);
                select({ version: e.target.value || null });
              }}
            >
              <option value="">Select a cleaned version...</option>
              {sources.data?.map((s) => (
                <option key={s.version_id} value={s.version_id}>
                  #{s.dataset_id} {s.dataset_name} · {s.version_tag} · {TASK_LABELS[s.task]} · train {formatNumber(s.row_counts.train)}
                </option>
              ))}
            </select>
          )}
          {source && (
            <p className="mt-2 text-xs text-slate-500">
              Task <strong>{TASK_LABELS[source.task]}</strong> · train {formatNumber(source.row_counts.train)} / test{" "}
              {formatNumber(source.row_counts.test)} rows · {source.feature_sets} feature set(s) already · cleaned{" "}
              {formatDateTime(source.created_at)}
            </p>
          )}
        </section>

        <section className="card">
          <h2 className="mb-3 text-lg font-semibold">2. Build</h2>
          {!source && <p className="text-sm text-slate-500">Choose a cleaned version first.</p>}
          {source?.task === "network" && (
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
              <li>Starts from the cleaned version's feature columns; identifiers are refused.</li>
              <li>Drops constant, near-constant (one value in ≥ 99.9 % of rows) and exact-copy columns, decided on <strong>train only</strong>.</li>
              <li>No scaling: the planned models are trees (RandomForest, XGBoost).</li>
              <li className="text-slate-500">Live-compatible subset (PCAP): future work, cut in hackathon mode.</li>
            </ul>
          )}
          {source?.task === "phishing_url" && (
            <>
              <ul className="mb-3 list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
                <li>12 lexical features from the <strong>hostname only</strong> (no path, query, https or www).</li>
                <li>TLD risk fitted on <strong>train only</strong> (out-of-fold for training rows).</li>
              </ul>
              <label className="block text-sm font-medium" htmlFor="extra">Extra test set (optional)</label>
              <select
                id="extra"
                className="input-field mt-1"
                value={extraId ?? ""}
                onChange={(e) => setExtraId(e.target.value ? Number(e.target.value) : null)}
              >
                <option value="">None</option>
                {extraChoices.map((d) => (
                  <option key={d.id} value={d.id}>
                    #{d.id} {d.name} · {formatNumber(d.rows)} rows
                  </option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-500">
                Hosts whose registered domain is in the training split are removed. A phishing-only set (OpenPhish) measures recall only.
              </p>
            </>
          )}
          <button type="button" className="btn-primary mt-4" disabled={!source || start.isPending || jobId !== null} onClick={build}>
            <Play className="h-4 w-4" aria-hidden /> Build feature set
          </button>
        </section>
      </div>

      {jobId !== null && (
        <section className="card mb-6">
          <JobProgress jobId={jobId} title="Building features" />
          <p className="mt-2 text-xs text-slate-500">CIC-IDS2017 v1-clean (1.5 M training rows) takes about 1 minute; PhiUSIIL about 30 seconds.</p>
        </section>
      )}

      {(sets.data?.length ?? 0) > 0 && (
        <section className="mb-4 flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold">Feature sets:</span>
          {sets.data!.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => select({ set: String(s.id) })}
              className={s.id === shown.data?.id ? "btn-primary px-3 py-1 text-xs" : "btn-secondary px-3 py-1 text-xs"}
              title={formatDateTime(s.created_at)}
            >
              #{s.dataset_id} {s.version_tag} · {s.tag} · {TASK_LABELS[s.task]} ({s.n_features})
            </button>
          ))}
        </section>
      )}
      {shown.isLoading && <p className="text-sm text-slate-500">Loading feature set...</p>}
      {shown.data && <FeatureSetView fs={shown.data} />}
    </>
  );
}
