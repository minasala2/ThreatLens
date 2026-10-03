import { AlertTriangle, Download, KeyRound } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import type { DataSource } from "../../api/types";
import { useImportSource, useSources } from "../../hooks/useDatasets";
import type { StartedItem } from "./AddDatasetModal";

/** One card per free source, with a badge saying whether it needs an API key. */
export function ImportTab({ onStarted }: { onStarted: (item: StartedItem) => void }) {
  const sources = useSources();
  if (sources.isError) return <p className="text-sm text-red-600">Could not load sources: {sources.error.message}</p>;
  if (!sources.data) return <p className="text-sm text-slate-500">Loading sources...</p>;
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      {sources.data.map((s) => (
        <SourceCard key={s.id} source={s} onStarted={onStarted} />
      ))}
    </div>
  );
}

function KeyBadge({ source }: { source: DataSource }) {
  if (source.key === "none") return <Badge className="bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">no key</Badge>;
  if (source.key_configured) return <Badge className="bg-green-100 text-green-700 dark:bg-green-950 dark:text-green-300">key saved</Badge>;
  if (source.key === "optional") return <Badge className="bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">key optional</Badge>;
  return <Badge className="bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300">needs key</Badge>;
}

function Badge({ className, children }: { className: string; children: string }) {
  return <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${className}`}>
    <KeyRound className="h-3 w-3" aria-hidden />{children}
  </span>;
}

function SourceCard({ source, onStarted }: { source: DataSource; onStarted: (item: StartedItem) => void }) {
  const [limit, setLimit] = useState(source.default_limit ?? 0);
  const run = useImportSource();
  const blocked = source.key === "required" && !source.key_configured;
  const malware = source.label === "malicious_other";

  function start() {
    run.mutate(
      { source: source.id, limit: source.default_limit ? limit : undefined },
      { onSuccess: (started) => onStarted({ ...started, title: `Importing ${source.name}` }) },
    );
  }

  return (
    <div className="flex flex-col gap-2 rounded-xl border border-slate-200 p-4 dark:border-slate-800">
      <div className="flex items-start justify-between gap-2">
        <h3 className="font-semibold">{source.name}</h3>
        <KeyBadge source={source} />
      </div>
      <p className="text-xs">
        Label: <code className={malware ? "text-red-700 dark:text-red-400" : ""}>{source.label}</code>
      </p>
      <p className="text-sm text-slate-600 dark:text-slate-300">{source.description}</p>
      {malware && (
        <p className="flex gap-1 text-xs text-red-700 dark:text-red-400">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> Malware links, not phishing. Never open them.
        </p>
      )}
      <p className="text-xs text-slate-500 dark:text-slate-400">{source.licence}</p>
      {source.default_limit !== null && (
        <label className="block text-sm">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Top N domains</span>
          <input
            type="number"
            className="input-field"
            min={1}
            max={source.max_limit ?? undefined}
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
          />
        </label>
      )}
      <div className="mt-auto pt-2">
        {blocked ? (
          <Link to="/settings" className="btn-secondary">
            <KeyRound className="h-4 w-4" aria-hidden /> Add key in Settings
          </Link>
        ) : (
          <button type="button" className="btn-primary" onClick={start} disabled={run.isPending || (source.default_limit !== null && limit < 1)}>
            <Download className="h-4 w-4" aria-hidden /> {run.isPending ? "Starting..." : "Import"}
          </button>
        )}
      </div>
    </div>
  );
}
