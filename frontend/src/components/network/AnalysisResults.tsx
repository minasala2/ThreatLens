import { AlertTriangle, Bell, BellOff, Download, Radar, ShieldCheck, ShieldOff } from "lucide-react";
import { useState } from "react";
import {
  Bar,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { API_URL } from "../../api/client";
import type { NetworkAnalysis, RuleResult } from "../../api/types";
import { useFlows, type FlowQuery } from "../../hooks/useNetwork";
import { AXIS, fmt3, legendText, seriesColor, useIsDark } from "../../lib/charts";
import { formatNumber } from "../../lib/format";
import { ConfusionMatrix } from "../training/ConfusionMatrix";
import { MetricCard } from "../training/MetricCard";

const CLASSES = ["Benign", "DoS/DDoS", "BruteForce", "PortScan"];
const RULE_COLOR = "#dc2626";
const NOT_SCORED_COLOR = "#94a3b8";
const PAGE_SIZE = 50;

const showTime = (t: string) => t.replace("T", " ").slice(0, 19);

function ClassBadge({ cls }: { cls: string | null }) {
  if (cls === null) return <span className="text-xs text-slate-500">not scored</span>;
  const benign = cls === "Benign";
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${
        benign
          ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300"
          : "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
      }`}
    >
      {benign ? <ShieldCheck className="h-3 w-3" aria-hidden /> : <AlertTriangle className="h-3 w-3" aria-hidden />}
      {cls}
    </span>
  );
}

/** Everything one finished analysis shows. Charts use the stored summary; flows are paged. */
export function AnalysisResults({ analysis }: { analysis: NetworkAnalysis }) {
  const { summary, metrics } = analysis;
  const alerts = summary.alerts;
  const counts = summary.class_counts ?? {};
  const rules = "port_scan" in analysis.rule_summary ? analysis.rule_summary : null;

  return (
    <div className="space-y-6">
      <div className="card space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-lg font-semibold">
            Analysis #{analysis.id}: {analysis.source_name}
          </h2>
          <span className="text-xs text-slate-500">
            Model #{analysis.model_id} {analysis.model_name} · {summary.time_range?.join(" to ")}
          </span>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <MetricCard label="Flows" value={formatNumber(analysis.rows_total)} />
          {CLASSES.map((c) => (
            <MetricCard key={c} label={`Predicted ${c}`} value={formatNumber(counts[c] ?? 0)} emphasis={c !== "Benign" && (counts[c] ?? 0) > 0} />
          ))}
          <MetricCard
            label="Not scored"
            value={formatNumber(analysis.rows_not_scored)}
            hint="Infinity/NaN rows: training dropped them, so the model never saw such values"
          />
        </div>
        <p className="text-sm">
          <strong>{formatNumber(analysis.rows_flagged)}</strong> flows flagged (non-Benign prediction or a rule hit).
        </p>
        {alerts &&
          (alerts.enabled ? (
            <p className="flex items-center gap-2 rounded-lg bg-amber-50 p-2 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
              <Bell className="h-4 w-4 shrink-0" aria-hidden />
              Alerts: {alerts.created.length} created, {alerts.extended.length} existing extended (from{" "}
              {formatNumber(analysis.rows_flagged)} flagged flows; grouped per source with a 5-minute gap
              {alerts.episodes.brute_force_folded_into_scans > 0 &&
                `; ${alerts.episodes.brute_force_folded_into_scans} brute-force hit(s) attached to a port-scan alert`}
              ). HOME_NET: {alerts.home_net.join(", ")}.
            </p>
          ) : (
            <p className="flex items-center gap-2 rounded-lg bg-slate-100 p-2 text-sm text-slate-700 dark:bg-slate-800 dark:text-slate-300">
              <BellOff className="h-4 w-4 shrink-0" aria-hidden />
              Create alerts was OFF (evaluation run): no alerts saved. With it on, the grouping would have made{" "}
              {alerts.episodes.total} alert(s): {Object.entries(alerts.episodes.by_type).map(([k, v]) => `${k} ${v}`).join(", ")}.
            </p>
          ))}
      </div>

      {alerts && <AlertGrouping alerts={alerts} />}
      {metrics && <Evaluation analysis={analysis} />}
      {rules && <Rules port={rules.port_scan} brute={rules.brute_force} notes={rules.notes} />}
      <TimelineChart analysis={analysis} />
      <TopSources analysis={analysis} />
      <FlowTable analysis={analysis} />
    </div>
  );
}

/** Why some flagged flows are not in any alert: the ML minimum, and (with labels) per-class coverage. */
function AlertGrouping({ alerts }: { alerts: NonNullable<NetworkAnalysis["summary"]["alerts"]> }) {
  const ep = alerts.episodes;
  const coverage = Object.entries(alerts.attack_coverage ?? {});
  return (
    <div className="card space-y-3">
      <h3 className="font-semibold">Alert grouping</h3>
      <p className="text-sm">
        Model alerts need at least <strong>{ep.ml_min_flows} flows</strong> (same class, host and source, gaps of at most
        5 minutes). <strong>{formatNumber(ep.ml_below_minimum)}</strong> ML episode(s) below the alert minimum (
        {formatNumber(ep.ml_below_minimum_flows)} flows
        {Object.keys(ep.ml_below_minimum_by_type).length > 0 &&
          `: ${Object.entries(ep.ml_below_minimum_by_type).map(([k, v]) => `${k} ${formatNumber(v)}`).join(", ")}`}
        ) stay visible as flagged flows in the table, but raise no alert. Rule alerts have no minimum.
      </p>
      {coverage.length > 0 && (
        <div className="overflow-x-auto">
          <p className="mb-1 text-xs text-slate-500">True attack flows (from the file's labels) and whether they ended up in an alert:</p>
          <table className="text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500">
                <th className="pr-6">True class</th>
                <th className="pr-6">Flows</th>
                <th className="pr-6">In an alert</th>
                <th className="pr-6">Below the minimum</th>
                <th>Missed by the model (and no rule)</th>
              </tr>
            </thead>
            <tbody>
              {coverage.map(([cls, c]) => (
                <tr key={cls} className="tabular-nums">
                  <td className="pr-6 font-medium">{cls}</td>
                  <td className="pr-6">{formatNumber(c.flows)}</td>
                  <td className="pr-6">{formatNumber(c.in_alert)}</td>
                  <td className="pr-6">{formatNumber(c.below_minimum)}</td>
                  <td>{formatNumber(c.model_missed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Evaluation({ analysis }: { analysis: NetworkAnalysis }) {
  const m = analysis.metrics!;
  const outOfScope = Object.entries(m.out_of_scope_labels ?? {});
  return (
    <div className="card space-y-3">
      <h3 className="font-semibold">Evaluation against the file's labels</h3>
      {m.note && (
        <p className="flex items-start gap-2 rounded-lg bg-amber-50 p-2 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {m.note}
        </p>
      )}
      {m.macro_f1 !== null && m.per_class && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <MetricCard label="Macro-F1" value={fmt3(m.macro_f1)} emphasis hint="Mean F1 of the 4 classes: tiny classes count as much as Benign" />
            <MetricCard label="Rows evaluated" value={formatNumber(m.evaluated_rows)} />
            <MetricCard label="Labelled but not scored" value={formatNumber(m.not_scored_labelled)} />
            <MetricCard label="Out-of-scope labels" value={formatNumber(outOfScope.reduce((s, [, n]) => s + n, 0))} hint={outOfScope.map(([k, n]) => `${k} ${n}`).join(", ") || "none"} />
          </div>
          <div className="overflow-x-auto">
            <table className="text-sm">
              <thead>
                <tr className="text-left text-xs text-slate-500">
                  <th className="pr-6">Class</th>
                  <th className="pr-6">Precision</th>
                  <th className="pr-6">Recall</th>
                  <th className="pr-6">F1</th>
                  <th>Support</th>
                </tr>
              </thead>
              <tbody>
                {m.per_class.map((c) => (
                  <tr key={c.class} className="tabular-nums">
                    <td className="pr-6 font-medium">{c.class}</td>
                    <td className="pr-6">{fmt3(c.precision)}</td>
                    <td className="pr-6">{fmt3(c.recall)}</td>
                    <td className="pr-6">{fmt3(c.f1)}</td>
                    <td>{formatNumber(c.support)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {m.confusion && <ConfusionMatrix confusion={m.confusion} />}
        </>
      )}
    </div>
  );
}

function RuleBlock({ title, rule, unit }: { title: string; rule: RuleResult; unit: string }) {
  return (
    <div className="space-y-2">
      <h4 className="flex items-center gap-2 text-sm font-semibold">
        <Radar className="h-4 w-4" aria-hidden /> {title}
        <span className="font-normal text-slate-500">
          ({rule.windows} window(s) fired, {rule.source_count} source(s), {formatNumber(rule.flows)} flows)
        </span>
      </h4>
      {rule.sources.length === 0 ? (
        <p className="text-sm text-slate-500">Did not fire.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500">
                <th className="pr-4">Source</th>
                <th className="pr-4">Windows</th>
                <th className="pr-4">Peak {unit}/min</th>
                <th className="pr-4">Peak minute</th>
                <th>Flows by original label</th>
              </tr>
            </thead>
            <tbody>
              {rule.sources.map((s) => (
                <tr key={s.src} className="tabular-nums">
                  <td className="pr-4 font-mono">{s.src}</td>
                  <td className="pr-4">{s.windows}</td>
                  <td className="pr-4">{formatNumber(s.peak)}</td>
                  <td className="pr-4">{s.peak_window}</td>
                  <td className="text-xs">
                    {Object.entries(s.flows_by_label).map(([k, v]) => `${k} ${formatNumber(v)}`).join(", ") || formatNumber(s.flows)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Rules({ port, brute, notes }: { port: RuleResult; brute: RuleResult; notes: string[] }) {
  return (
    <div className="card space-y-4">
      <h3 className="font-semibold">Rule detectors (baseline next to the model)</h3>
      <RuleBlock title={`Port scan: more than ${port.threshold} distinct destination ports from one source in one minute`} rule={port} unit="ports" />
      <RuleBlock title={`Brute force: more than ${brute.threshold} flows to port 21/22 from one source in one minute`} rule={brute} unit="flows" />
      <ul className="list-disc space-y-1 pl-5 text-xs text-slate-500 dark:text-slate-400">
        {notes.map((n) => (
          <li key={n}>{n}</li>
        ))}
      </ul>
    </div>
  );
}

function TimelineChart({ analysis }: { analysis: NetworkAnalysis }) {
  const dark = useIsDark();
  const [showBenign, setShowBenign] = useState(false);
  const tl = analysis.summary.timeline;
  if (!tl || tl.points.length === 0) return null;
  const shown = CLASSES.filter((c) => showBenign || c !== "Benign");
  return (
    <div className="card space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Timeline: flows per {tl.bucket} by predicted class</h3>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={showBenign} onChange={(e) => setShowBenign(e.target.checked)} />
          Show Benign (it dwarfs the attacks)
        </label>
      </div>
      <div className="h-72">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={tl.points} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
            <CartesianGrid strokeDasharray="3 3" stroke={dark ? "#334155" : "#e2e8f0"} />
            <XAxis dataKey="t" {...AXIS} tickFormatter={(t: string) => (tl.bucket === "hour" ? t.slice(5, 13) : t.slice(11, 16))} minTickGap={24} />
            <YAxis yAxisId="flows" {...AXIS} label={{ value: "flows", angle: -90, position: "insideLeft", fill: "#64748b", fontSize: 12 }} />
            <YAxis yAxisId="rules" orientation="right" {...AXIS} label={{ value: "rule-hit flows", angle: 90, position: "insideRight", fill: "#64748b", fontSize: 12 }} />
            <Tooltip contentStyle={{ background: dark ? "#0f172a" : "#fff", borderColor: dark ? "#334155" : "#e2e8f0" }} />
            <Legend formatter={legendText} />
            {shown.map((c) => (
              <Bar key={c} yAxisId="flows" dataKey={c} stackId="cls" fill={seriesColor(CLASSES.indexOf(c), dark)} isAnimationActive={false} />
            ))}
            <Bar yAxisId="flows" dataKey="Not scored" stackId="cls" fill={NOT_SCORED_COLOR} isAnimationActive={false} />
            <Line yAxisId="rules" dataKey="rule_hits" name="Rule hits" stroke={RULE_COLOR} strokeWidth={2} dot={{ r: 2 }} isAnimationActive={false} />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

function TopSources({ analysis }: { analysis: NetworkAnalysis }) {
  const top = analysis.summary.top_sources ?? [];
  if (top.length === 0) return null;
  const max = Math.max(...top.map((t) => t.flagged));
  return (
    <div className="card space-y-2">
      <h3 className="font-semibold">Top {top.length} source IPs by flagged flows</h3>
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs text-slate-500">
            <th className="pr-4">Source</th>
            <th className="w-1/3 pr-4">Flagged</th>
            <th className="pr-4">All flows</th>
            <th className="pr-4">Model says</th>
            <th>Rule hits</th>
          </tr>
        </thead>
        <tbody>
          {top.map((t) => (
            <tr key={t.src} className="tabular-nums">
              <td className="pr-4 font-mono">{t.src}</td>
              <td className="pr-4">
                <div className="flex items-center gap-2">
                  <div className="h-2 rounded bg-red-500" style={{ width: `${Math.max(2, (100 * t.flagged) / max)}%` }} aria-hidden />
                  {formatNumber(t.flagged)}
                </div>
              </td>
              <td className="pr-4">{formatNumber(t.flows)}</td>
              <td className="pr-4 text-xs">{Object.entries(t.classes).map(([k, v]) => `${k} ${formatNumber(v)}`).join(", ") || "Benign only"}</td>
              <td>{formatNumber(t.rule_hits)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FlowTable({ analysis }: { analysis: NetworkAnalysis }) {
  const [query, setQuery] = useState<FlowQuery>({ flaggedOnly: true, pred: "", rule: false, page: 1, size: PAGE_SIZE });
  const flows = useFlows(analysis.id, query, analysis.status === "done");
  const total = flows.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / query.size));
  const set = (patch: Partial<FlowQuery>) => setQuery((q) => ({ ...q, page: 1, ...patch }));

  return (
    <div className="card space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Flows ({formatNumber(total)})</h3>
        <a className="btn-secondary px-2 py-1 text-xs" href={`${API_URL}/network/analyses/${analysis.id}/export.csv`}>
          <Download className="h-3 w-3" aria-hidden /> Export flagged flows (CSV)
        </a>
      </div>
      <div className="flex flex-wrap items-center gap-4 text-sm">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={query.flaggedOnly} onChange={(e) => set({ flaggedOnly: e.target.checked })} />
          Flagged only
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={query.rule} onChange={(e) => set({ rule: e.target.checked })} />
          Rule hits only
        </label>
        <label className="flex items-center gap-2">
          Predicted class
          <select className="input-field py-1" value={query.pred} onChange={(e) => set({ pred: e.target.value })}>
            <option value="">any</option>
            {CLASSES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-slate-500">
              <th className="pr-3">Time</th>
              <th className="pr-3">Source</th>
              <th className="pr-3">Destination</th>
              <th className="pr-3">Proto</th>
              <th className="pr-3">Duration</th>
              <th className="pr-3">Predicted</th>
              <th className="pr-3">Confidence</th>
              <th className="pr-3">Rule hits</th>
              <th>Original label</th>
            </tr>
          </thead>
          <tbody className={flows.isFetching ? "opacity-60" : ""}>
            {flows.data?.rows.map((r) => (
              <tr key={r.row} className="border-t border-slate-100 tabular-nums dark:border-slate-800">
                <td className="whitespace-nowrap pr-3">{showTime(r.time)}</td>
                <td className="pr-3 font-mono text-xs">
                  {r.src}:{r.sport}
                </td>
                <td className="pr-3 font-mono text-xs">
                  {r.dst}:{r.dport}
                </td>
                <td className="pr-3">{r.proto === 6 ? "TCP" : r.proto === 17 ? "UDP" : r.proto}</td>
                <td className="pr-3">{r.duration === null ? "-" : `${(r.duration / 1000).toFixed(1)} ms`}</td>
                <td className="pr-3">
                  <ClassBadge cls={r.pred} />
                </td>
                <td className="pr-3">{r.conf === null ? "-" : `${(100 * r.conf).toFixed(0)} %`}</td>
                <td className="pr-3">
                  {r.rule_hits ? (
                    <span className="rounded bg-red-50 px-1.5 py-0.5 text-xs font-medium text-red-700 dark:bg-red-950 dark:text-red-300">{r.rule_hits}</span>
                  ) : (
                    ""
                  )}
                </td>
                <td className="text-xs">{r.orig_label ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {flows.data && flows.data.rows.length === 0 && (
          <p className="flex items-center gap-2 py-4 text-sm text-slate-500">
            <ShieldOff className="h-4 w-4" aria-hidden /> No flows match these filters.
          </p>
        )}
      </div>
      <div className="flex items-center justify-end gap-2 text-sm">
        <button type="button" className="btn-secondary px-2 py-1 text-xs" disabled={query.page <= 1} onClick={() => setQuery((q) => ({ ...q, page: q.page - 1 }))}>
          Previous
        </button>
        <span className="tabular-nums">
          Page {query.page} of {formatNumber(pages)}
        </span>
        <button type="button" className="btn-secondary px-2 py-1 text-xs" disabled={query.page >= pages} onClick={() => setQuery((q) => ({ ...q, page: q.page + 1 }))}>
          Next
        </button>
      </div>
    </div>
  );
}
