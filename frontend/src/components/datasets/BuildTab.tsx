import { AlertTriangle, Hammer } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { useBuildPhishing, useDatasets } from "../../hooks/useDatasets";
import { formatNumber } from "../../lib/format";
import type { StartedItem } from "./AddDatasetModal";

const PHISHING_SOURCES = ["openphish", "phishtank"];

/**
 * Wizard: pick phishing sources + one benign (Tranco) list + a ratio. The server normalises,
 * de-duplicates, removes URLs that appear with both labels, and samples benign URLs.
 */
export function BuildTab({ onStarted }: { onStarted: (item: StartedItem) => void }) {
  const datasets = useDatasets();
  const build = useBuildPhishing();
  const ready = useMemo(
    () => (datasets.data ?? []).filter((d) => d.status === "ready" && d.type === "phishing_url" && d.source !== "built"),
    [datasets.data],
  );
  const phishingChoices = ready.filter((d) => d.source !== "urlhaus" && d.source !== "tranco");
  const benignChoices = ready.filter((d) => d.source === "tranco");

  const [phishIds, setPhishIds] = useState<number[]>([]);
  const [benignId, setBenignId] = useState<number | null>(null);
  const [ratio, setRatio] = useState(1);
  const [name, setName] = useState("");

  // Sensible defaults: tick the phishing feeds, choose the newest Tranco list.
  useEffect(() => {
    if (phishIds.length === 0) setPhishIds(phishingChoices.filter((d) => PHISHING_SOURCES.includes(d.source)).map((d) => d.id));
    if (benignId === null && benignChoices[0]) setBenignId(benignChoices[0].id);
  }, [ready.length]); // re-run only when the list of usable datasets changes

  const phishRows = phishingChoices.filter((d) => phishIds.includes(d.id)).reduce((n, d) => n + (d.rows ?? 0), 0);

  function toggle(id: number) {
    setPhishIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function submit() {
    if (benignId === null) return;
    build.mutate(
      { phishing_dataset_ids: phishIds, benign_dataset_id: benignId, ratio, name: name.trim() || undefined },
      { onSuccess: (started) => onStarted({ ...started, title: "Building phishing URL dataset" }) },
    );
  }

  if (!datasets.data) return <p className="text-sm text-slate-500">Loading datasets...</p>;
  if (phishingChoices.length === 0 || benignChoices.length === 0) {
    return (
      <p className="text-sm text-slate-600 dark:text-slate-300">
        First import at least one phishing source (OpenPhish or PhishTank) and Tranco in the <strong>Import from source</strong> tab.
        URLhaus is not offered here: it is malware, not phishing.
      </p>
    );
  }

  return (
    <div className="space-y-4">
      <fieldset>
        <legend className="mb-1 text-sm text-slate-600 dark:text-slate-300">Phishing sources (label: phishing)</legend>
        {phishingChoices.map((d) => (
          <label key={d.id} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={phishIds.includes(d.id)} onChange={() => toggle(d.id)} />
            {d.name} <span className="text-xs text-slate-500">({formatNumber(d.rows)} URLs)</span>
          </label>
        ))}
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-3">
        <label className="block text-sm sm:col-span-2">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Benign list (label: legitimate)</span>
          <select className="input-field" value={benignId ?? ""} onChange={(e) => setBenignId(Number(e.target.value))}>
            {benignChoices.map((d) => (
              <option key={d.id} value={d.id}>{d.name} ({formatNumber(d.rows)} URLs)</option>
            ))}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Benign per phishing URL</span>
          <input type="number" className="input-field" min={0.1} max={10} step={0.1} value={ratio} onChange={(e) => setRatio(Number(e.target.value))} />
        </label>
      </div>
      <label className="block text-sm">
        <span className="mb-1 block text-slate-600 dark:text-slate-300">Name (optional)</span>
        <input className="input-field" value={name} onChange={(e) => setName(e.target.value)} placeholder="Phishing URLs Oct 2026" />
      </label>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        About {formatNumber(phishRows)} phishing URLs before de-duplication, so roughly {formatNumber(Math.round(phishRows * ratio))} benign
        URLs will be sampled.
      </p>
      <p className="flex gap-2 rounded-lg bg-amber-50 p-3 text-xs text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
        Known bias: Tranco gives only home pages (https://domain/), while phishing URLs have long paths. A model may learn
        "long path = phishing", so results on this dataset are optimistic. This warning is saved with the dataset for your report.
      </p>
      <button type="button" className="btn-primary" onClick={submit} disabled={build.isPending || phishIds.length === 0 || benignId === null || ratio <= 0}>
        <Hammer className="h-4 w-4" aria-hidden /> {build.isPending ? "Starting..." : "Build dataset"}
      </button>
    </div>
  );
}
