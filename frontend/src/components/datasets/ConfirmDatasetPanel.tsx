import { CheckCircle2, Info } from "lucide-react";
import { useEffect, useState } from "react";

import type { DatasetType } from "../../api/types";
import { useDataset, usePresets, useUpdateDataset } from "../../hooks/useDatasets";
import { toast } from "../../lib/toast";
import { TYPE_LABELS } from "./DatasetStatusBadge";

/**
 * Shown after ingest: what the detector guessed and why, with dropdowns to correct it.
 * Nothing is final until the user clicks "Confirm", because a wrong label column would
 * silently ruin every later phase.
 */
export function ConfirmDatasetPanel({ datasetId, onConfirmed }: { datasetId: number; onConfirmed?: () => void }) {
  const { data: ds } = useDataset(datasetId);
  const presets = usePresets();
  const update = useUpdateDataset(datasetId);
  const [type, setType] = useState<DatasetType>("unknown");
  const [preset, setPreset] = useState<string>("");
  const [label, setLabel] = useState<string>("");

  // Start from the detector's guess once the dataset has loaded.
  useEffect(() => {
    if (!ds) return;
    setType(ds.type);
    setPreset(ds.preset ?? "");
    setLabel(ds.label_column ?? "");
  }, [ds?.id, ds?.type, ds?.preset, ds?.label_column]); // only when the saved values change

  if (!ds) return null;
  const detection = ds.detection;

  function choosePreset(id: string) {
    setPreset(id);
    const p = presets.data?.find((x) => x.id === id);
    if (p) {
      setType(p.type);
      if (ds!.columns.includes(p.label_column)) setLabel(p.label_column);
    }
  }

  function confirm() {
    update.mutate(
      { type, preset: preset || null, label_column: label || null, confirmed: true },
      {
        onSuccess: () => {
          toast.success(`"${ds!.name}" confirmed.`);
          onConfirmed?.();
        },
      },
    );
  }

  if (ds.confirmed) {
    return (
      <p className="flex items-center gap-2 text-sm text-green-700 dark:text-green-400">
        <CheckCircle2 className="h-4 w-4" aria-hidden /> Confirmed: {TYPE_LABELS[ds.type]}, preset{" "}
        {ds.preset ?? "none"}, label column <code>{ds.label_column ?? "none"}</code>.
      </p>
    );
  }

  const presetNotes = presets.data?.find((p) => p.id === preset)?.notes;
  return (
    <div className="space-y-3 rounded-xl border border-amber-300 bg-amber-50/60 p-4 dark:border-amber-800 dark:bg-amber-950/30">
      <div>
        <h3 className="font-semibold">Check what was detected</h3>
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Detection confidence: <strong>{detection.confidence ?? "n/a"}</strong>. Correct anything that is wrong, then confirm.
        </p>
        {detection.reasons && (
          <ul className="mt-2 list-disc pl-5 text-xs text-slate-600 dark:text-slate-400">
            {detection.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <label className="block text-sm">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Dataset type</span>
          <select className="input-field" value={type} onChange={(e) => setType(e.target.value as DatasetType)}>
            {Object.entries(TYPE_LABELS).map(([id, text]) => (
              <option key={id} value={id}>{text}</option>
            ))}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Preset</span>
          <select className="input-field" value={preset} onChange={(e) => choosePreset(e.target.value)}>
            <option value="">No preset</option>
            {presets.data?.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-slate-600 dark:text-slate-300">Label column</span>
          <select className="input-field" value={label} onChange={(e) => setLabel(e.target.value)}>
            <option value="">No label column</option>
            {ds.columns.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
        </label>
      </div>
      {presetNotes && (
        <p className="flex gap-2 text-xs text-slate-600 dark:text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> {presetNotes}
        </p>
      )}
      <button type="button" className="btn-primary" onClick={confirm} disabled={update.isPending || type === "unknown"}>
        <CheckCircle2 className="h-4 w-4" aria-hidden /> {update.isPending ? "Saving..." : "Confirm"}
      </button>
      {type === "unknown" && <p className="text-xs text-amber-700 dark:text-amber-400">Choose a dataset type first.</p>}
    </div>
  );
}
