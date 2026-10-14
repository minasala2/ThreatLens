import { AlertTriangle, ArrowLeft, RefreshCw, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { DATASET_BUSY, type DatasetDetail, type DatasetProfile } from "../api/types";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { Tabs } from "../components/Tabs";
import { ConfirmDatasetPanel } from "../components/datasets/ConfirmDatasetPanel";
import { DatasetStatusBadge, TYPE_LABELS } from "../components/datasets/DatasetStatusBadge";
import { JobProgress } from "../components/datasets/JobProgress";
import { LabelChart } from "../components/datasets/LabelChart";
import { VirtualTable } from "../components/datasets/VirtualTable";
import { useDataset, useDeleteDataset, usePreview, useProfile, useReprofile } from "../hooks/useDatasets";
import { formatBytes, formatCell, formatDateTime, formatNumber } from "../lib/format";
import { toast } from "../lib/toast";

type TabId = "overview" | "preview" | "columns" | "labels" | "provenance";
const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "preview", label: "Preview" },
  { id: "columns", label: "Columns" },
  { id: "labels", label: "Labels" },
  { id: "provenance", label: "Provenance" },
];

export function DatasetDetailPage() {
  const id = Number(useParams().id);
  const [search, setSearch] = useSearchParams();
  const tab = (search.get("tab") as TabId) || "overview"; // in the URL, so refresh keeps the tab
  const { data: ds, isError, error } = useDataset(Number.isFinite(id) ? id : null);
  const ready = ds?.status === "ready";
  // The profile query key includes the job id, so a re-profile fetches the new profile.
  const profile = useProfile(id, !!ready, `${ds?.job_id}-${ds?.status}`);

  if (isError) return <p className="text-red-600">Could not load dataset: {error.message}</p>;
  if (!ds) return <p className="text-slate-500">Loading...</p>;

  return (
    <>
      <Link to="/datasets" className="mb-3 inline-flex items-center gap-1 text-sm text-slate-500 hover:text-slate-800 dark:hover:text-slate-200">
        <ArrowLeft className="h-4 w-4" aria-hidden /> All datasets
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <PageHeader
          title={ds.name}
          description={`${TYPE_LABELS[ds.type]} · preset ${ds.preset ?? "none"} · label column ${ds.label_column ?? "not set"}`}
        />
        <div className="flex items-center gap-2">
          <DatasetStatusBadge status={ds.status} confirmed={ds.confirmed} />
          <ReprofileButton ds={ds} />
          <DeleteButton ds={ds} />
        </div>
      </div>

      {DATASET_BUSY.includes(ds.status) && ds.job_id !== null && (
        <section className="card mb-6"><JobProgress jobId={ds.job_id} title="Working on this dataset" /></section>
      )}
      {(ds.status === "failed" || ds.status === "cancelled") && (
        <section className="card mb-6 border-red-300 dark:border-red-900">
          <p className="text-sm text-red-700 dark:text-red-300">{ds.error}</p>
          {ds.versions.length === 0 && <p className="mt-1 text-xs text-slate-500">No data was kept. Delete this entry and try again.</p>}
        </section>
      )}
      {ready && !ds.confirmed && <section className="mb-6"><ConfirmDatasetPanel datasetId={ds.id} /></section>}

      <section className="card">
        <Tabs tabs={TABS} active={tab} onChange={(t) => setSearch({ tab: t }, { replace: true })} />
        {tab === "provenance" ? (
          <ProvenanceTab ds={ds} />
        ) : !ready ? (
          <p className="text-sm text-slate-500">The data is not ready yet.</p>
        ) : profile.isError ? (
          <p className="text-sm text-red-600">Could not load the profile: {profile.error.message}</p>
        ) : !profile.data ? (
          <p className="text-sm text-slate-500">Loading profile...</p>
        ) : tab === "overview" ? (
          <OverviewTab ds={ds} p={profile.data} />
        ) : tab === "preview" ? (
          <PreviewTab id={ds.id} />
        ) : tab === "columns" ? (
          <ColumnsTab p={profile.data} />
        ) : profile.data.labels ? (
          <LabelChart labels={profile.data.labels} />
        ) : (
          <p className="text-sm text-slate-600 dark:text-slate-300">No label column is set. Choose one in the review panel (or re-confirm the dataset).</p>
        )}
      </section>
    </>
  );
}

// ----- header buttons ---------------------------------------------------------------------------
function ReprofileButton({ ds }: { ds: DatasetDetail }) {
  const reprofile = useReprofile(ds.id);
  if (ds.versions.length === 0) return null;
  return (
    <button type="button" className="btn-secondary" disabled={DATASET_BUSY.includes(ds.status) || reprofile.isPending} onClick={() => reprofile.mutate()}>
      <RefreshCw className="h-4 w-4" aria-hidden /> Re-profile
    </button>
  );
}

function DeleteButton({ ds }: { ds: DatasetDetail }) {
  const [asking, setAsking] = useState(false);
  const del = useDeleteDataset();
  const navigate = useNavigate();
  const original = ds.provenance.original_path as string | undefined;
  return (
    <>
      <button type="button" className="btn-danger" disabled={DATASET_BUSY.includes(ds.status)} onClick={() => setAsking(true)}>
        <Trash2 className="h-4 w-4" aria-hidden /> Delete
      </button>
      {asking && (
        <Modal title={`Delete "${ds.name}"?`} onClose={() => setAsking(false)}>
          <p className="text-sm">This removes the dataset record and the files Threatifier created for it (parquet and uploaded copy).</p>
          {original && (
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              Your original at <code className="break-all">{original}</code> is <strong>not</strong> touched.
            </p>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setAsking(false)}>Keep it</button>
            <button
              type="button"
              className="btn-danger"
              disabled={del.isPending}
              onClick={() =>
                del.mutate(ds.id, {
                  onSuccess: () => {
                    toast.success(`Deleted "${ds.name}".`);
                    navigate("/datasets");
                  },
                })
              }
            >
              <Trash2 className="h-4 w-4" aria-hidden /> Delete
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

// ----- tabs -------------------------------------------------------------------------------------
function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
      <p className="text-xs uppercase text-slate-500 dark:text-slate-400">{label}</p>
      <p className="mt-1 text-xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{hint}</p>}
    </div>
  );
}

const pct = (x: number) => `${(100 * x).toFixed(2)}%`;

function OverviewTab({ ds, p }: { ds: DatasetDetail; p: DatasetProfile }) {
  const report = ds.versions.find((v) => v.tag === "v0-raw")?.report ?? {}; // ingest notes, not a cleaning report
  const warnings = [
    ...((report.warnings as string[] | undefined) ?? []),
    ...((ds.provenance.warnings as string[] | undefined) ?? []),
    ...(ds.provenance.warning ? [String(ds.provenance.warning)] : []),
  ];
  const originalBytes = (ds.provenance.size_bytes as number | undefined) ??
    ((report.files as { bytes?: number }[] | undefined) ?? []).reduce((n, f) => n + (f.bytes ?? 0), 0);
  const sampled = p.sample_rows < p.rows;

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Rows" value={formatNumber(p.rows)} />
        <Stat label="Columns" value={p.columns} hint={`${p.numeric_columns} numeric`} />
        <Stat label="Size on disk (parquet)" value={formatBytes(p.parquet_bytes)} hint={originalBytes ? `original ${formatBytes(originalBytes)}` : undefined} />
        <Stat
          label="Classes"
          value={p.labels ? p.labels.distinct : "-"}
          hint={p.labels?.imbalance_ratio ? `imbalance ${p.labels.imbalance_ratio.toLocaleString()} : 1` : "no label column"}
        />
        <Stat label="Missing cells" value={formatNumber(p.total_missing)} />
        <Stat label="Empty rows" value={formatNumber(p.empty_rows)} hint="rows with no value at all; removed in Cleaning" />
        <Stat label="Infinite values" value={formatNumber(p.total_infinite)} hint="e.g. Flow Bytes/s when duration is 0" />
        <Stat label="Duplicate rows" value={pct(p.duplicate_rate)} hint={`all columns${sampled ? `, first ${formatNumber(p.sample_rows)} rows` : ""}`} />
        <Stat
          label="Duplicates ignoring IDs"
          value={pct(p.duplicate_rate_features)}
          hint="without Flow ID, IPs, ports, Timestamp: what a model sees"
        />
      </div>

      {warnings.length > 0 && (
        <div className="space-y-2">
          {warnings.map((w) => (
            <p key={w} className="flex gap-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {w}
            </p>
          ))}
        </div>
      )}

      {ds.detection.reasons && (
        <div>
          <h3 className="mb-1 text-sm font-semibold">Why Threatifier thinks this is {TYPE_LABELS[ds.detection.type ?? "unknown"]}</h3>
          <ul className="list-disc pl-5 text-sm text-slate-600 dark:text-slate-300">
            {ds.detection.reasons.map((r) => <li key={r}>{r}</li>)}
          </ul>
        </div>
      )}
    </div>
  );
}

const PAGE = 500;

function PreviewTab({ id }: { id: number }) {
  const [offset, setOffset] = useState(0);
  const preview = usePreview(id, offset, PAGE, true);
  if (preview.isError) return <p className="text-sm text-red-600">{preview.error.message}</p>;
  if (!preview.data) return <p className="text-sm text-slate-500">Loading rows...</p>;
  const { total_rows: total, rows, columns } = preview.data;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span>
          Rows {formatNumber(Math.min(offset + 1, total))}-{formatNumber(Math.min(offset + rows.length, total))} of {formatNumber(total)}
          {preview.isFetching && <span className="ml-2 text-slate-400">loading...</span>}
        </span>
        <div className="flex gap-2">
          <button type="button" className="btn-secondary px-3 py-1" disabled={offset === 0} onClick={() => setOffset(0)}>First</button>
          <button type="button" className="btn-secondary px-3 py-1" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
          <button type="button" className="btn-secondary px-3 py-1" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          <button type="button" className="btn-secondary px-3 py-1" disabled={offset + PAGE >= total} onClick={() => setOffset(Math.floor((total - 1) / PAGE) * PAGE)}>Last</button>
        </div>
      </div>
      <VirtualTable columns={columns} rows={rows} firstRowNumber={offset} />
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Yellow cells are missing values; red text is an infinite value. This is the raw data, exactly as imported.
      </p>
    </div>
  );
}

function ColumnsTab({ p }: { p: DatasetProfile }) {
  const [filter, setFilter] = useState("");
  const [problemsOnly, setProblemsOnly] = useState(false);
  const cols = p.column_stats.filter(
    (c) =>
      c.name.toLowerCase().includes(filter.toLowerCase()) &&
      (!problemsOnly || c.missing > 0 || (c.infinite ?? 0) > 0 || c.unique <= 1),
  );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <input className="input-field max-w-xs" placeholder="Filter columns" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={problemsOnly} onChange={(e) => setProblemsOnly(e.target.checked)} />
          Only columns with missing, infinite or constant values
        </label>
      </div>
      <div className="max-h-[560px] overflow-auto">
        <table className="w-full text-left text-sm">
          <thead className="sticky top-0 bg-white text-xs uppercase text-slate-500 dark:bg-slate-900 dark:text-slate-400">
            <tr>
              <th className="py-2 pr-4">Column</th>
              <th className="py-2 pr-4">Type</th>
              <th className="py-2 pr-4 text-right">Missing</th>
              <th className="py-2 pr-4 text-right">Unique</th>
              <th className="py-2 pr-4 text-right">Min</th>
              <th className="py-2 pr-4 text-right">Max</th>
              <th className="py-2 text-right">Infinity</th>
            </tr>
          </thead>
          <tbody>
            {cols.map((c) => (
              <tr key={c.name} className="border-t border-slate-100 dark:border-slate-800">
                <td className="py-1.5 pr-4 font-medium">{c.name}</td>
                <td className="py-1.5 pr-4 font-mono text-xs">{c.dtype}</td>
                <td className={`py-1.5 pr-4 text-right tabular-nums ${c.missing ? "text-amber-700 dark:text-amber-400" : ""}`}>
                  {formatNumber(c.missing)} {c.missing > 0 && <span className="text-xs">({c.missing_pct}%)</span>}
                </td>
                <td className={`py-1.5 pr-4 text-right tabular-nums ${c.unique <= 1 ? "text-amber-700 dark:text-amber-400" : ""}`}>
                  {formatNumber(c.unique)}
                  {c.unique_capped && "+"}
                </td>
                <td className="py-1.5 pr-4 text-right tabular-nums">{formatCell(c.min, 16)}</td>
                <td className="py-1.5 pr-4 text-right tabular-nums">{formatCell(c.max, 16)}</td>
                <td className={`py-1.5 text-right tabular-nums ${(c.infinite ?? 0) > 0 ? "text-red-600 dark:text-red-400" : ""}`}>
                  {c.infinite === null ? "-" : formatNumber(c.infinite)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Unique values are counted over all rows up to {formatNumber(p.unique_cap)} ("+" means at least that many). Min/max ignore
        infinite values. A column with 1 unique value is constant and carries no information for a model.
      </p>
    </div>
  );
}

function ProvenanceTab({ ds }: { ds: DatasetDetail }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="mb-2 text-sm font-semibold">Where this data came from</h3>
        <KeyValues data={ds.provenance} />
      </div>
      <div>
        <h3 className="mb-2 text-sm font-semibold">Versions</h3>
        {ds.versions.length === 0 ? (
          <p className="text-sm text-slate-500">No versions yet.</p>
        ) : (
          ds.versions.map((v) => (
            <div key={v.id} className="mb-3 rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
              <p>
                <strong>{v.tag}</strong> ·{" "}
                {Object.entries(v.row_counts).map(([k, n]) => `${formatNumber(n)} ${k}`).join(" · ")} rows · {formatBytes(v.size_bytes)} · created {formatDateTime(v.created_at)}
              </p>
              {v.tag === "v0-raw" && v.report && <KeyValues data={v.report} />}
              {v.tag !== "v0-raw" && (
                <Link to={`/cleaning?dataset=${ds.id}&version=${v.id}`} className="text-xs text-indigo-600 hover:underline dark:text-indigo-400">
                  Open the cleaning report
                </Link>
              )}
            </div>
          ))
        )}
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Put the source, download time, row count and licence in your report: anyone can then check or repeat the experiment.
      </p>
    </div>
  );
}

function KeyValues({ data }: { data: Record<string, unknown> }) {
  return (
    <dl className="grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[200px_1fr]">
      {Object.entries(data).map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-slate-500 dark:text-slate-400">{k.replace(/_/g, " ")}</dt>
          <dd className="break-all">
            {v !== null && typeof v === "object" ? (
              <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded bg-slate-100 p-2 text-xs dark:bg-slate-800">{JSON.stringify(v, null, 2)}</pre>
            ) : (
              String(v ?? "-")
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}
