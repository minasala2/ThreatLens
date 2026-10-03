import { Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { PageHeader } from "../components/PageHeader";
import { AddDatasetModal } from "../components/datasets/AddDatasetModal";
import { DatasetStatusBadge, TYPE_LABELS } from "../components/datasets/DatasetStatusBadge";
import { useDatasets } from "../hooks/useDatasets";
import { formatBytes, formatDateTime, formatNumber } from "../lib/format";

const SOURCE_LABELS: Record<string, string> = {
  upload: "Upload",
  local_path: "Local path",
  openphish: "OpenPhish",
  phishtank: "PhishTank",
  tranco: "Tranco",
  urlhaus: "URLhaus",
  built: "Built",
};

export function DatasetsPage() {
  const datasets = useDatasets();
  const [adding, setAdding] = useState(false);

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <PageHeader
          title="Datasets"
          description="Upload, register or import datasets, then inspect them before cleaning."
          help="Every dataset is stored as a compressed parquet file (version v0-raw) next to its profile: row counts, missing and infinite values, duplicates and the class balance. Your original files are never changed."
        />
        <button type="button" className="btn-primary" onClick={() => setAdding(true)}>
          <Plus className="h-4 w-4" aria-hidden /> Add dataset
        </button>
      </div>

      <section className="card">
        {datasets.isError ? (
          <p className="text-sm text-red-600 dark:text-red-400">Could not load datasets: {datasets.error.message}</p>
        ) : !datasets.data ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : datasets.data.length === 0 ? (
          <div className="py-10 text-center">
            <p className="text-sm text-slate-500 dark:text-slate-400">No datasets yet.</p>
            <button type="button" className="btn-primary mt-3" onClick={() => setAdding(true)}>
              <Plus className="h-4 w-4" aria-hidden /> Add your first dataset
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Name</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4 text-right">Rows</th>
                  <th className="py-2 pr-4 text-right">Size</th>
                  <th className="py-2 pr-4 text-right">Versions</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2">Created</th>
                </tr>
              </thead>
              <tbody>
                {datasets.data.map((ds) => (
                  <tr key={ds.id} className="border-t border-slate-100 align-top dark:border-slate-800">
                    <td className="py-2 pr-4">
                      <Link to={`/datasets/${ds.id}`} className="font-medium text-indigo-600 hover:underline dark:text-indigo-400">
                        {ds.name}
                      </Link>
                      <div className="text-xs text-slate-500 dark:text-slate-400">{SOURCE_LABELS[ds.source] ?? ds.source}</div>
                      {ds.error && <div className="mt-1 max-w-md text-xs text-red-600 dark:text-red-400">{ds.error}</div>}
                    </td>
                    <td className="py-2 pr-4 whitespace-nowrap">{TYPE_LABELS[ds.type] ?? ds.type}</td>
                    <td className="py-2 pr-4 text-right tabular-nums">{formatNumber(ds.rows)}</td>
                    <td className="py-2 pr-4 text-right tabular-nums whitespace-nowrap">{formatBytes(ds.size_bytes)}</td>
                    <td className="py-2 pr-4 text-right tabular-nums">{ds.version_count}</td>
                    <td className="py-2 pr-4"><DatasetStatusBadge status={ds.status} confirmed={ds.confirmed} /></td>
                    <td className="py-2 whitespace-nowrap">{formatDateTime(ds.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {adding && <AddDatasetModal onClose={() => setAdding(false)} />}
    </>
  );
}
