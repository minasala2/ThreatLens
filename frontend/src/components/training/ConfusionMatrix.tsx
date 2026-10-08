import { useState } from "react";

import type { SplitMetrics } from "../../api/types";
import { heatColor, useIsDark } from "../../lib/charts";

/**
 * Confusion matrix as a heatmap table. Rows = the true class, columns = what the model said.
 * The diagonal holds the correct answers. Colour = share of the ROW (that is the class's recall),
 * so a tiny class like PortScan is as visible as Benign; the exact counts are always printed.
 */
export function ConfusionMatrix({ confusion }: { confusion: SplitMetrics["confusion"] }) {
  const dark = useIsDark();
  const [mode, setMode] = useState<"normalised" | "counts">("normalised");
  const { labels, counts, normalised } = confusion;

  return (
    <div>
      <div className="mb-2 flex items-center gap-3 text-sm">
        <span className="text-slate-500">Show:</span>
        {(["normalised", "counts"] as const).map((m) => (
          <label key={m} className="flex items-center gap-1">
            <input type="radio" name="cm-mode" checked={mode === m} onChange={() => setMode(m)} />
            {m === "normalised" ? "% of true class" : "row counts"}
          </label>
        ))}
      </div>
      <div className="overflow-x-auto">
        <table className="border-separate border-spacing-0.5 text-sm" aria-label="Confusion matrix">
          <thead>
            <tr>
              <th className="p-1 text-left text-xs font-normal text-slate-500">true ↓ / predicted →</th>
              {labels.map((l) => (
                <th key={l} scope="col" className="min-w-[88px] p-1 text-center text-xs font-semibold">
                  {l}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {labels.map((rowLabel, i) => (
              <tr key={rowLabel}>
                <th scope="row" className="whitespace-nowrap p-1 pr-3 text-right text-xs font-semibold">
                  {rowLabel}
                </th>
                {labels.map((colLabel, j) => {
                  const share = normalised[i][j];
                  const { bg, fg } = heatColor(share, dark);
                  return (
                    <td
                      key={colLabel}
                      title={`True ${rowLabel}, predicted ${colLabel}: ${counts[i][j].toLocaleString()} rows (${(100 * share).toFixed(2)} % of ${rowLabel})`}
                      className={`rounded p-2 text-center tabular-nums ${i === j ? "ring-2 ring-inset ring-slate-900/30 dark:ring-white/40" : ""}`}
                      style={{ backgroundColor: bg, color: fg }}
                    >
                      <div className="font-semibold">
                        {mode === "normalised" ? pct(share) : counts[i][j].toLocaleString()}
                      </div>
                      <div className="text-[10px] opacity-80">
                        {mode === "normalised" ? counts[i][j].toLocaleString() : pct(share)}
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-slate-500">
        Framed cells (the diagonal) are correct answers. Read one row at a time: of all the flows that truly are this
        class, which share did the model put in each column? The diagonal % is that class's recall.
      </p>
    </div>
  );
}

/** Small but non-zero shares get more digits, so "0.0 %" never hides real mistakes. */
function pct(share: number): string {
  if (share > 0 && share < 0.001) return `${(100 * share).toFixed(3)} %`;
  return `${(100 * share).toFixed(1)} %`;
}
