import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import type { ReactNode } from "react";

import type { CleaningReport, CleaningStep, LeakageCheck, ScenarioCheck, ShortcutRow, SplitRow } from "../../api/types";
import { formatDateTime, formatNumber } from "../../lib/format";

export const th = "px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400";
export const td = "px-3 py-1.5 align-top";
export const num = `${td} text-right tabular-nums`;

/** Everything the cleaning job reported, in the order a reader needs it. */
export function CleaningReportView({ report }: { report: CleaningReport }) {
  const network = report.kind === "network_flow";
  return (
    <div className="space-y-6">
      <Summary report={report} />
      {report.warnings.length > 0 && <Warnings warnings={report.warnings} />}
      <Section title="Rows removed per step" help="Cleaning only removes or renames data. Missing-value filling and scaling happen later, fitted on the training split only.">
        <StepsTable steps={report.steps} showHoldout={network} />
      </Section>
      <Section
        title="Train / test per class"
        help={
          network
            ? `Temporal split: inside every original label in every file, the earliest ${pct(report.split.train_fraction)} of rows are train and the latest rows are test. Duplicates were removed before splitting.`
            : `Split grouped by registered domain: a domain is wholly in train or wholly in test (${formatNumber(report.split.domains?.train)} vs ${formatNumber(report.split.domains?.test)} domains).`
        }
      >
        <SplitTable rows={report.split.by_class} minTest={report.split.min_test_rows} />
        {report.split.by_label.length > 0 && (
          <details className="mt-3">
            <summary className="cursor-pointer text-sm text-indigo-600 dark:text-indigo-400">Per original label and file</summary>
            <SplitTable rows={report.split.by_label} minTest={report.split.min_test_rows} detailed />
          </details>
        )}
      </Section>
      {report.shortcut_check && <ShortcutSection check={report.shortcut_check} />}
      {report.scenario && <ScenarioSection scenario={report.scenario} />}
      {report.timestamps && (
        <Section title="Timestamps per file" help={`Rule: ${report.timestamps.rule}.`}>
          <Table head={["File", "Formats found", "Shifted to PM", "First", "Last"]}>
            {report.timestamps.files.map((f) => (
              <tr key={f.file}>
                <td className={td}>{f.file}</td>
                <td className={`${td} font-mono text-xs`}>
                  {Object.entries(f.formats).map(([shape, n]) => (
                    <div key={shape}>{shape} × {formatNumber(n)}</div>
                  ))}
                </td>
                <td className={num}>{formatNumber(f.shifted_to_pm)}</td>
                <td className={`${td} font-mono text-xs`}>{f.first.replace("T", " ")}</td>
                <td className={`${td} font-mono text-xs`}>{f.last.replace("T", " ")}</td>
              </tr>
            ))}
          </Table>
        </Section>
      )}
      {report.labels && (
        <Section title="Label mapping applied" help="Original labels (after fixing their text) and the target class each one became.">
          <Table head={["Original label", "Rows", "Target"]}>
            {report.labels.map((l) => (
              <tr key={l.label}>
                <td className={td}>{l.label}</td>
                <td className={num}>{formatNumber(l.rows)}</td>
                <td className={td}>
                  <TargetChip target={l.target} />
                </td>
              </tr>
            ))}
          </Table>
        </Section>
      )}
      <ColumnsSection report={report} />
    </div>
  );
}

const pct = (x: number) => `${Math.round(x * 100)}%`;

function Summary({ report }: { report: CleaningReport }) {
  return (
    <section className="card">
      <div className="flex flex-wrap gap-6">
        {Object.entries(report.row_counts).map(([name, n]) => (
          <div key={name}>
            <p className="text-xs uppercase tracking-wide text-slate-500">{name === "holdout" ? "Hold-out (scenario)" : name}</p>
            <p className="text-2xl font-bold tabular-nums">{formatNumber(n)}</p>
          </div>
        ))}
        <div className="ml-auto text-right text-xs text-slate-500">
          <p>Recipe {report.recipe_id} · seed {report.split.seed}</p>
          <p>Finished {formatDateTime(report.finished_at)}</p>
        </div>
      </div>
      <h3 className="mb-2 mt-4 text-sm font-semibold">Leakage checks</h3>
      <div className="flex flex-wrap gap-2">
        {report.leakage.map((c) => (
          <LeakageBadge key={c.id} check={c} />
        ))}
      </div>
    </section>
  );
}

export function LeakageBadge({ check }: { check: LeakageCheck }) {
  const Icon = check.passed ? CheckCircle2 : XCircle;
  const colours = check.passed
    ? "bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300"
    : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300";
  return (
    <span title={check.explanation} className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${colours}`}>
      <Icon className="h-4 w-4" aria-hidden />
      {check.name}: {formatNumber(check.value)}
    </span>
  );
}

export function Warnings({ warnings }: { warnings: string[] }) {
  return (
    <section className="card border-amber-300 bg-amber-50 dark:border-amber-900 dark:bg-amber-950/40">
      <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-amber-800 dark:text-amber-300">
        <AlertTriangle className="h-4 w-4" aria-hidden /> Warnings
      </h3>
      <ul className="list-disc space-y-1 pl-5 text-sm text-amber-900 dark:text-amber-200">
        {warnings.map((w) => (
          <li key={w}>{w}</li>
        ))}
      </ul>
    </section>
  );
}

export function Section({ title, help, children }: { title: string; help?: string; children: ReactNode }) {
  return (
    <section className="card">
      <h2 className="text-lg font-semibold">{title}</h2>
      {help && <p className="mb-3 mt-1 text-sm text-slate-500 dark:text-slate-400">{help}</p>}
      {children}
    </section>
  );
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="border-b border-slate-200 dark:border-slate-800">
          <tr>
            {head.map((h) => (
              <th key={h} className={th}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 dark:divide-slate-800">{children}</tbody>
      </table>
    </div>
  );
}

/** "PortScan 76,265 · DoS Hulk 4,990" from a {label: count} detail, biggest first. */
function countsText(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const entries = Object.entries(value as Record<string, number>).sort((a, b) => b[1] - a[1]);
  return entries.length ? entries.map(([k, n]) => `${k} ${formatNumber(n)}`).join(" · ") : null;
}

function stepDetail(step: CleaningStep): string | null {
  const d = step.details;
  if (d.by_label) return countsText(d.by_label);
  if (d.excluded_by_label) return countsText(d.excluded_by_label);
  if (d.unknown) return countsText(d.unknown);
  if (typeof d.feature_patterns === "number") return `${formatNumber(d.feature_patterns)} feature patterns`;
  if (typeof d.changed === "number") return `${formatNumber(d.changed)} URLs changed`;
  if (typeof d.domains === "number") return `${formatNumber(d.domains)} domains`;
  if (typeof d.urls === "number") return `${formatNumber(d.urls)} URLs`;
  if (Array.isArray(d.labels)) return `labels: ${d.labels.join(", ")}`;
  return null;
}

function StepsTable({ steps, showHoldout }: { steps: CleaningStep[]; showHoldout: boolean }) {
  const head = ["#", "Step", "Rows before", "Removed", "Rows after", ...(showHoldout ? ["Infiltration kept"] : []), "Details"];
  return (
    <Table head={head}>
      {steps.map((s, i) => (
        <tr key={s.step}>
          <td className={`${td} text-slate-400`}>{i + 1}</td>
          <td className={td}>{s.label}</td>
          <td className={num}>{formatNumber(s.rows_before)}</td>
          <td className={`${num} ${s.removed > 0 ? "font-semibold text-red-600 dark:text-red-400" : "text-slate-400"}`}>
            {s.removed > 0 ? `−${formatNumber(s.removed)}` : "0"}
          </td>
          <td className={num}>{formatNumber(s.rows_after)}</td>
          {showHoldout && <td className={num}>{formatNumber(s.holdout_rows)}</td>}
          <td className={`${td} text-xs text-slate-500 dark:text-slate-400`}>{stepDetail(s)}</td>
        </tr>
      ))}
    </Table>
  );
}

function SplitTable({ rows, minTest, detailed = false }: { rows: SplitRow[]; minTest: number; detailed?: boolean }) {
  const head = detailed ? ["Class", "Original label", "File", "Train", "Test", ""] : ["Class", "Train", "Test", ""];
  return (
    <Table head={head}>
      {rows.map((r) => (
        <tr key={`${r.class}|${r.label ?? ""}|${r.file ?? ""}`}>
          <td className={td}>{r.class}</td>
          {detailed && <td className={td}>{r.label}</td>}
          {detailed && <td className={`${td} text-xs`}>{r.file}</td>}
          <td className={num}>{formatNumber(r.train)}</td>
          <td className={num}>{formatNumber(r.test)}</td>
          <td className={td}>
            {r.few_test_rows && (
              <span className="inline-flex items-center gap-1 text-xs font-semibold text-amber-700 dark:text-amber-400">
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
                {r.train + r.test === 0 ? "0 rows in this dataset" : `fewer than ${minTest} test rows`}
              </span>
            )}
          </td>
        </tr>
      ))}
    </Table>
  );
}

function TargetChip({ target }: { target: string }) {
  const style =
    target === "exclude"
      ? "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
      : target === "holdout"
        ? "bg-purple-100 text-purple-800 dark:bg-purple-950 dark:text-purple-300"
        : "bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-300";
  const text = target === "holdout" ? "hold-out (correlation scenario)" : target;
  return <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${style}`}>{text}</span>;
}

function ScenarioSection({ scenario }: { scenario: ScenarioCheck }) {
  if (!scenario.available) {
    return (
      <Section title="Correlation scenario check">
        <p className="text-sm text-slate-500">{scenario.reason}</p>
      </Section>
    );
  }
  const ips = (list: ScenarioCheck["source_ips"]) =>
    (list ?? []).map((x) => `${x.ip} (${x.internal ? "internal" : "external"}, ${formatNumber(x.rows)} rows)`).join(", ");
  return (
    <Section
      title="Correlation scenario check"
      help="Read-only look at the held-out Infiltration rows (no model). The victim counts use the raw scenario file, because a live sensor sees every flow. The correlation step uses this to decide whether a 'many ports from one source' rule would fire."
    >
      <dl className="mb-4 grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
        <dt className="text-slate-500">Hold-out rows</dt>
        <dd>
          {formatNumber(scenario.rows)} ({formatNumber(scenario.non_finite_rows)} with infinity/NaN,{" "}
          {formatNumber(scenario.identical_to_train_or_test_rows)} identical to a train/test row)
        </dd>
        <dt className="text-slate-500">Time range</dt>
        <dd className="font-mono text-xs">
          {scenario.time_first?.replace("T", " ")} → {scenario.time_last?.replace("T", " ")}
        </dd>
        <dt className="text-slate-500">Source IPs</dt>
        <dd>{ips(scenario.source_ips)}</dd>
        <dt className="text-slate-500">Destination IPs</dt>
        <dd>{ips(scenario.destination_ips)}</dd>
        <dt className="text-slate-500">Destination ports</dt>
        <dd>{countsText(scenario.destination_ports)}</dd>
      </dl>
      <h3 className="mb-1 text-sm font-semibold">Victim's own traffic, {scenario.window}</h3>
      <Table head={["Victim IP", "Flows originated", "Distinct dst IPs", "Distinct dst ports", "Max ports in 1 min", "BENIGN", "PortScan", "Infiltration", "Other"]}>
        {(scenario.victims ?? []).map((v) => (
          <tr key={v.ip}>
            <td className={`${td} font-mono`}>{v.ip}</td>
            <td className={num}>{formatNumber(v.flows_originated)}</td>
            <td className={num}>{formatNumber(v.distinct_destination_ips)}</td>
            <td className={num}>{formatNumber(v.distinct_destination_ports)}</td>
            <td className={num} title={v.busiest_minute ? `at ${v.busiest_minute.replace("T", " ")}` : undefined}>
              {formatNumber(v.max_distinct_ports_in_one_minute)}
            </td>
            {["BENIGN", "PortScan", "Infiltration", "other"].map((k) => (
              <td key={k} className={num}>
                {formatNumber(v.label_breakdown[k])}
              </td>
            ))}
          </tr>
        ))}
      </Table>
    </Section>
  );
}

function ColumnsSection({ report }: { report: CleaningReport }) {
  const c = report.columns;
  const renamed = Object.entries(c.rename_map);
  return (
    <Section title="Columns" help="Identifier columns stay in the files (correlation needs IPs and times) but are never model features.">
      <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
        <dt className="text-slate-500">Features</dt>
        <dd>
          <details>
            <summary className="cursor-pointer">{c.feature_columns.length} columns</summary>
            <p className="mt-1 text-xs text-slate-500">{c.feature_columns.join(", ")}</p>
          </details>
        </dd>
        <dt className="text-slate-500">Identifiers (not features)</dt>
        <dd>{c.identifier_columns.join(", ") || "none"}</dd>
        <dt className="text-slate-500">Helper columns</dt>
        <dd>{c.helper_columns.join(", ")} · label column “{c.label_column}”</dd>
        <dt className="text-slate-500">Dropped columns</dt>
        <dd>{c.dropped_columns.join(", ") || "none"}</dd>
        <dt className="text-slate-500">Renamed</dt>
        <dd>{renamed.length ? renamed.map(([a, b]) => `“${a}” → “${b}”`).join(", ") : "nothing renamed in this step"}</dd>
      </dl>
      {c.note && <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{c.note}</p>}
    </Section>
  );
}

/** Per-class URL signals before and after keeping only the host: no simple signal may separate the classes. */
function ShortcutSection({ check }: { check: { before: ShortcutRow[]; after: ShortcutRow[] } }) {
  const rows = [
    ...check.before.map((r) => ({ ...r, when: "Before (raw URL)" })),
    ...check.after.map((r) => ({ ...r, when: "After (hostname only)" })),
  ];
  return (
    <Section
      title="Shortcut check"
      help="In PhiUSIIL every legitimate URL is an https://www. homepage, so path, query, https and www would 'detect' phishing by how the data was collected. After keeping only the hostname they are 0 for both classes. Length is the URL length before and the host length after."
    >
      <Table head={["", "Class", "Rows", "% path", "% query", "% https", "% www", "Median length"]}>
        {rows.map((r) => (
          <tr key={r.when + r.class}>
            <td className={`${td} text-xs text-slate-500`}>{r.when}</td>
            <td className={td}>{r.class}</td>
            <td className={num}>{formatNumber(r.rows)}</td>
            <td className={num}>{r.pct_path}</td>
            <td className={num}>{r.pct_query}</td>
            <td className={num}>{r.pct_https}</td>
            <td className={num}>{r.pct_www}</td>
            <td className={num}>{r.median_length}</td>
          </tr>
        ))}
      </Table>
    </Section>
  );
}
