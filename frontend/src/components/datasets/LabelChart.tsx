import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import type { LabelInfo } from "../../api/types";
import { formatNumber } from "../../lib/format";

/**
 * Class counts as horizontal bars, one colour (it is a single series: no legend needed).
 * A log scale is offered because with 432,000 BENIGN rows and 5,900 SSH-Patator rows the
 * small classes are invisible on a linear axis, which is exactly the imbalance problem.
 */
export function LabelChart({ labels }: { labels: LabelInfo }) {
  const [log, setLog] = useState(false);
  const total = Object.values(labels.counts).reduce((a, b) => a + b, 0);
  const data = Object.entries(labels.counts).map(([label, count]) => ({ label, count }));
  const height = Math.max(160, data.length * 40 + 40);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Column <code>{labels.column}</code>: {labels.distinct} classes
          {labels.imbalance_ratio !== null && (
            <>
              {" "}· imbalance ratio <strong>{labels.imbalance_ratio.toLocaleString()} : 1</strong> (largest / smallest class)
            </>
          )}
        </p>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={log} onChange={(e) => setLog(e.target.checked)} /> Log scale
        </label>
      </div>
      {labels.too_many && (
        <p className="text-sm text-amber-700 dark:text-amber-400">
          This column has {formatNumber(labels.distinct)} different values, so it is probably not a label. Showing the 20 most common.
        </p>
      )}

      <div style={{ height }} className="text-indigo-600 dark:text-indigo-400">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} layout="vertical" margin={{ left: 8, right: 24 }} barCategoryGap={6}>
            <CartesianGrid horizontal={false} stroke="currentColor" strokeOpacity={0.12} />
            <XAxis
              type="number"
              scale={log ? "log" : "auto"}
              domain={log ? [1, "auto"] : [0, "auto"]}
              allowDataOverflow
              tickFormatter={(v: number) => v.toLocaleString()}
              tick={{ fontSize: 12, fill: "#64748b" }}
              stroke="#94a3b8"
            />
            <YAxis type="category" dataKey="label" width={170} tick={{ fontSize: 12, fill: "#64748b" }} stroke="#94a3b8" />
            <Tooltip
              cursor={{ fill: "currentColor", fillOpacity: 0.06 }}
              formatter={(value) => {
                const n = Number(value);
                return [`${n.toLocaleString()} rows (${((100 * n) / total).toFixed(2)}%)`, "Count"];
              }}
              contentStyle={{ fontSize: 12, borderRadius: 8 }}
            />
            <Bar dataKey="count" fill="currentColor" radius={[0, 4, 4, 0]} maxBarSize={28} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* The same numbers as a table: exact values, and readable without colour. */}
      <table className="w-full max-w-md text-left text-sm">
        <thead className="text-xs uppercase text-slate-500 dark:text-slate-400">
          <tr>
            <th className="py-1 pr-4">Class</th>
            <th className="py-1 pr-4 text-right">Rows</th>
            <th className="py-1 text-right">Share</th>
          </tr>
        </thead>
        <tbody>
          {data.map((d) => (
            <tr key={d.label} className="border-t border-slate-100 dark:border-slate-800">
              <td className="py-1 pr-4">{d.label}</td>
              <td className="py-1 pr-4 text-right tabular-nums">{d.count.toLocaleString()}</td>
              <td className="py-1 text-right tabular-nums">{((100 * d.count) / total).toFixed(2)}%</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
