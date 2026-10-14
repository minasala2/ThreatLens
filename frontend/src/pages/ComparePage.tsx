import { ArrowLeft, Download } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Link, useSearchParams } from "react-router-dom";

import type { Run } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { useCompareRuns } from "../hooks/useTraining";
import { AXIS, downloadCsv, fmt3, legendText, seriesColor, useIsDark } from "../lib/charts";
import { formatBytes } from "../lib/format";
import { VARIANT_LABELS } from "./ExperimentPage";

/** Short name of a run for legends and column headers: "#12 XGBoost (no subdomain)". */
function runName(r: Run): string {
  return `#${r.id} ${r.algorithm_label}${r.variant === "all" ? "" : " (no subdomain)"}`;
}

/** Rows of the comparison table: [label, value per run]. The same rows go into the CSV. */
function tableRows(runs: Run[]): { label: string; values: (string | number | null)[]; better?: "high" | "low" }[] {
  const classes = runs[0].metrics.test!.per_class.map((c) => c.class);
  const t = (r: Run) => r.metrics.test!;
  return [
    { label: "Macro-F1", values: runs.map((r) => t(r).macro_f1), better: "high" },
    ...classes.map((c) => ({
      label: `F1 ${c}`,
      values: runs.map((r) => t(r).per_class.find((p) => p.class === c)?.f1 ?? null),
      better: "high" as const,
    })),
    ...classes.map((c) => ({
      label: `Recall ${c}`,
      values: runs.map((r) => t(r).per_class.find((p) => p.class === c)?.recall ?? null),
      better: "high" as const,
    })),
    { label: "Weighted-F1", values: runs.map((r) => t(r).weighted_f1), better: "high" },
    { label: "Accuracy (secondary)", values: runs.map((r) => t(r).accuracy), better: "high" },
    { label: "PR-AUC", values: runs.map((r) => t(r).pr_auc), better: "high" },
    { label: "ROC-AUC", values: runs.map((r) => t(r).roc_auc), better: "high" },
    { label: "Validation macro-F1", values: runs.map((r) => r.metrics.validation?.macro_f1 ?? null), better: "high" },
    { label: "Training time (s)", values: runs.map((r) => r.metrics.train_seconds ?? null), better: "low" },
    { label: "Inference (ms / 1,000 rows)", values: runs.map((r) => r.metrics.inference_ms_per_1000 ?? null), better: "low" },
    { label: "Model size (bytes)", values: runs.map((r) => r.metrics.model_size_bytes ?? null), better: "low" },
    { label: "Threshold", values: runs.map((r) => r.threshold) },
    { label: "Features", values: runs.map((r) => `${r.n_features} (${VARIANT_LABELS[r.variant] ?? r.variant})`) },
  ];
}

/** Side-by-side metrics of 2-4 runs, a grouped F1 chart and a CSV export. */
export function ComparePage() {
  const [search] = useSearchParams();
  const ids = (search.get("ids") ?? "").split(",").map(Number).filter((n) => Number.isInteger(n) && n > 0);
  const compare = useCompareRuns(ids);
  const dark = useIsDark();

  if (ids.length < 2) return <p className="text-sm text-slate-500">Pick 2-4 runs on an experiment page and press Compare.</p>;
  if (compare.isLoading) return <p className="text-sm text-slate-500">Loading runs...</p>;
  if (compare.error || !compare.data) return <p className="text-sm text-red-600">{compare.error?.message}</p>;
  const runs = compare.data;
  const rows = tableRows(runs);
  const chartData = rows
    .filter((r) => r.label === "Macro-F1" || r.label.startsWith("F1 "))
    .map((r) => ({ metric: r.label.replace("F1 ", ""), ...Object.fromEntries(runs.map((run, i) => [runName(run), r.values[i]])) }));

  const exportCsv = () =>
    downloadCsv(`threatifier-compare-${ids.join("-")}.csv`, [["metric", ...runs.map(runName)], ...rows.map((r) => [r.label, ...r.values])]);

  return (
    <>
      <Link to={`/training/experiments/${runs[0].experiment_id}`} className="mb-3 inline-flex items-center gap-1 text-sm text-indigo-600 hover:underline dark:text-indigo-400">
        <ArrowLeft className="h-4 w-4" aria-hidden /> Experiment #{runs[0].experiment_id}
      </Link>
      <PageHeader title="Compare runs" description={`${runs.length} runs · ${runs[0].task === "network" ? "Network flows" : "Phishing URLs"} · all numbers on the test split`} />

      <section className="card mb-6">
        <h2 className="mb-3 text-lg font-semibold">F1 per class and macro-F1</h2>
        <div style={{ height: 320 }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} margin={{ left: 4, right: 16 }} barGap={2} barCategoryGap="20%">
              <CartesianGrid vertical={false} stroke="#5a5a5a" strokeOpacity={0.25} />
              <XAxis dataKey="metric" {...AXIS} />
              <YAxis domain={[0, 1]} ticks={[0, 0.2, 0.4, 0.6, 0.8, 1]} width={40} {...AXIS} />
              <Tooltip formatter={(v, name) => [fmt3(Number(v)), name]} cursor={{ fill: "#5a5a5a", fillOpacity: 0.12 }} contentStyle={{ fontSize: 12, borderRadius: 8 }} />
              <Legend wrapperStyle={{ fontSize: 12 }} formatter={legendText} />
              {runs.map((r, i) => (
                <Bar key={r.id} dataKey={runName(r)} fill={seriesColor(i, dark)} radius={[4, 4, 0, 0]} maxBarSize={36} isAnimationActive={false} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section className="card">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-lg font-semibold">All metrics</h2>
          <button type="button" className="btn-secondary" onClick={exportCsv}>
            <Download className="h-4 w-4" aria-hidden /> Export CSV
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-slate-500">
              <tr>
                <th className="py-2 pr-3 uppercase">Metric</th>
                {runs.map((r, i) => (
                  <th key={r.id} className="py-2 pr-3 text-right">
                    <span className="mr-1 inline-block h-2.5 w-2.5 rounded-sm align-middle" style={{ backgroundColor: seriesColor(i, dark) }} aria-hidden />
                    <Link to={`/training/runs/${r.id}`} className="text-indigo-600 hover:underline dark:text-indigo-400">{runName(r)}</Link>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const numbers = row.values.filter((v): v is number => typeof v === "number");
                const best = row.better && numbers.length > 1 ? (row.better === "high" ? Math.max(...numbers) : Math.min(...numbers)) : null;
                return (
                  <tr key={row.label} className="border-t border-slate-100 dark:border-slate-800">
                    <td className="py-1 pr-3">{row.label}</td>
                    {row.values.map((v, i) => (
                      <td key={i} className={`py-1 pr-3 text-right tabular-nums ${v === best ? "font-bold" : ""}`}>
                        {display(row.label, v)}
                        {v === best && <span className="sr-only"> (best)</span>}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-xs text-slate-500">Bold = best value in the row (higher is better for scores, lower for time and size).</p>
      </section>
    </>
  );
}

function display(label: string, v: string | number | null): string {
  if (v === null) return "-";
  if (typeof v === "string") return v;
  if (label.startsWith("Model size")) return formatBytes(v);
  if (label.startsWith("Training time") || label.startsWith("Inference")) return v.toFixed(2);
  if (label === "Threshold") return v.toFixed(4);
  return fmt3(v);
}
