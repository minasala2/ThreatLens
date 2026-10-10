import { RotateCcw, Save } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import type { ModelRecord } from "../../api/types";
import { useSaveThreshold, useThresholdCurve } from "../../hooks/useModels";
import { AXIS, fmt3, legendText, seriesColor, useIsDark } from "../../lib/charts";
import { formatNumber } from "../../lib/format";
import { toast } from "../../lib/toast";

/** Index of the curve point a threshold behaves like: the lowest stored threshold >= it. */
function indexAt(thresholds: number[], t: number): number {
  const i = thresholds.findIndex((x) => x >= t);
  return i === -1 ? thresholds.length - 1 : i;
}

/**
 * Threshold tuner for the phishing URL model. Every number comes from the VALIDATION split
 * (carved from train); the test split is never shown here, otherwise we would be tuning on it.
 * The slider walks over real curve points, so the saved threshold gives exactly the numbers shown.
 */
export function ThresholdTuner({ model }: { model: ModelRecord }) {
  const dark = useIsDark();
  const curve = useThresholdCurve(model.id);
  const save = useSaveThreshold();
  const points = curve.data?.points ?? [];
  const thresholds = useMemo(() => points.map((p) => p.threshold), [points]);
  const [index, setIndex] = useState(0);

  // Start the slider at the threshold the model uses now.
  useEffect(() => {
    if (curve.data && curve.data.current_threshold !== null) setIndex(indexAt(thresholds, curve.data.current_threshold));
  }, [curve.data, thresholds]);

  if (curve.isLoading) return <p className="text-sm text-slate-500">Loading the validation curve...</p>;
  if (curve.error || !curve.data) return <p className="text-sm text-red-600">{curve.error?.message ?? "No curve."}</p>;

  const c = curve.data;
  const point = points[index];
  const current = c.current_threshold ?? c.phase4_threshold;
  const changed = Math.abs(point.threshold - current) > 1e-12;
  const flaggedLegit = Math.round(point.fpr * c.negatives);
  const missedPhish = Math.round((1 - point.recall) * c.positives);

  const onSave = () =>
    save.mutate(
      { id: model.id, threshold: point.threshold },
      {
        onSuccess: (r) => toast.success(`Threshold ${r.point.threshold.toFixed(4)} saved; the scanner uses it from now on.`),
        onError: (e) => toast.error(e.message),
      },
    );

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Validation split only: {formatNumber(c.rows)} hosts ({formatNumber(c.positives)} phishing,{" "}
        {formatNumber(c.negatives)} legitimate), carved from train. A host is called <strong>phishing</strong> when its score
        is at or above the threshold. Lower threshold = more phishing caught, more legitimate sites flagged.
      </p>

      <div>
        <label htmlFor="thr" className="flex justify-between text-sm font-medium">
          <span>Threshold</span>
          <span className="font-mono">{point.threshold.toFixed(4)}</span>
        </label>
        <input
          id="thr"
          type="range"
          min={0}
          max={points.length - 1}
          step={1}
          value={index}
          onChange={(e) => setIndex(Number(e.target.value))}
          className="mt-1 w-full accent-indigo-600"
        />
        <div className="mt-1 flex flex-wrap gap-2 text-xs">
          <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => setIndex(indexAt(thresholds, c.phase4_threshold))}>
            <RotateCcw className="h-3 w-3" aria-hidden /> Training threshold ({c.phase4_threshold.toFixed(4)}, F1-best on validation)
          </button>
          {c.current_threshold !== null && Math.abs(c.current_threshold - c.phase4_threshold) > 1e-12 && (
            <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => setIndex(indexAt(thresholds, c.current_threshold!))}>
              Saved ({c.current_threshold.toFixed(4)})
            </button>
          )}
        </div>
      </div>

      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[
          ["Precision", point.precision, "of hosts flagged, share really phishing"],
          ["Recall", point.recall, `phishing caught; ${formatNumber(missedPhish)} missed`],
          ["False-positive rate", point.fpr, `${formatNumber(flaggedLegit)} legitimate hosts flagged`],
          ["F1 (phishing)", point.f1, "balance of precision and recall"],
        ].map(([label, value, hint]) => (
          <div key={label as string} className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <dt className="text-xs text-slate-500">{label}</dt>
            <dd className="text-xl font-semibold tabular-nums">{fmt3(value as number)}</dd>
            <dd className="text-xs text-slate-500">{hint}</dd>
          </div>
        ))}
      </dl>

      <div style={{ height: 240 }}>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={points} margin={{ left: 8, right: 16, bottom: 18 }}>
            <CartesianGrid stroke="#5a5a5a" strokeOpacity={0.25} />
            <XAxis
              type="number"
              dataKey="threshold"
              domain={[0, 1]}
              ticks={[0, 0.2, 0.4, 0.6, 0.8, 1]}
              {...AXIS}
              label={{ value: "Threshold", position: "insideBottom", offset: -10, fontSize: 12, fill: "#A3A3A3" }}
            />
            <YAxis type="number" domain={[0, 1]} ticks={[0, 0.25, 0.5, 0.75, 1]} width={44} {...AXIS} />
            <Tooltip
              formatter={(v, name) => [Number(v).toFixed(3), name]}
              labelFormatter={(x) => `Threshold ${Number(x).toFixed(4)}`}
              contentStyle={{ fontSize: 12, borderRadius: 8 }}
            />
            <Legend verticalAlign="top" height={28} wrapperStyle={{ fontSize: 12 }} formatter={legendText} />
            <Line dataKey="precision" name="Precision" stroke={seriesColor(0, dark)} strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line dataKey="recall" name="Recall" stroke={seriesColor(1, dark)} strokeWidth={2} dot={false} isAnimationActive={false} />
            <Line dataKey="fpr" name="False-positive rate" stroke={seriesColor(2, dark)} strokeWidth={2} dot={false} isAnimationActive={false} />
            <ReferenceLine x={point.threshold} stroke="#A3A3A3" strokeDasharray="4 3" />
          </LineChart>
        </ResponsiveContainer>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className="btn-primary" disabled={!changed || save.isPending} onClick={onSave}>
          <Save className="h-4 w-4" aria-hidden /> Save threshold {point.threshold.toFixed(4)}
        </button>
        <span className="text-xs text-slate-500">
          {changed ? "Not saved yet." : "This is the threshold inference uses now."} The test macro-F1 on the Models table stays the
          training number (measured at {c.phase4_threshold.toFixed(4)}).
        </span>
      </div>
    </div>
  );
}
