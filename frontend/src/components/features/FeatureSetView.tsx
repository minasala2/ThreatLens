import { useMemo, useState } from "react";

import type { ExcludedFeature, FeatureSet, FeatureStat } from "../../api/types";
import { formatDateTime, formatNumber } from "../../lib/format";
import { LeakageBadge, Section, Table, Warnings, num, td } from "../cleaning/CleaningReportView";

const REASON_TEXT: Record<ExcludedFeature["reason"], string> = {
  constant: "Constant",
  near_constant: "Near-constant",
  duplicate: "Exact copy",
  identifier: "Identifier",
};

// A single feature this good on its own usually means a dataset collection shortcut.
const SHORTCUT_LEVEL = 0.9;

/** Everything a feature set records, in the order a reader needs it. */
export function FeatureSetView({ fs }: { fs: FeatureSet }) {
  const r = fs.report;
  const url = fs.task === "phishing_url";
  return (
    <div className="space-y-6">
      <Summary fs={fs} />
      {r.warnings.length > 0 && <Warnings warnings={r.warnings} />}
      <Section
        title={`Features used (${fs.feature_names.length}), in model order`}
        help="Training, scanning and analysis must give the model exactly these columns, in this order. Inference refuses anything else."
      >
        <Table head={url ? ["#", "Feature", "What it measures"] : ["#", "Feature"]}>
          {fs.feature_names.map((name, i) => (
            <tr key={name}>
              <td className={`${num} w-10 text-slate-500`}>{i + 1}</td>
              <td className={`${td} font-mono text-xs`}>{name}</td>
              {url && <td className={td}>{fs.config.descriptions?.[name]}</td>}
            </tr>
          ))}
        </Table>
      </Section>
      <Section
        title={`Excluded (${r.excluded.length} of ${r.n_candidates})`}
        help="Decided on the training split only. Every exclusion has a written reason."
      >
        {r.excluded.length === 0 ? (
          <p className="text-sm text-slate-500">Nothing excluded.</p>
        ) : (
          <Table head={["Feature", "Reason", "Why"]}>
            {r.excluded.map((e) => (
              <tr key={e.feature}>
                <td className={`${td} font-mono text-xs`}>{e.feature}</td>
                <td className={td}>
                  <span className="whitespace-nowrap rounded bg-slate-100 px-1.5 py-0.5 text-xs font-semibold dark:bg-slate-800">{REASON_TEXT[e.reason]}</span>
                </td>
                <td className={td}>{e.detail}</td>
              </tr>
            ))}
          </Table>
        )}
      </Section>
      <StatsSection fs={fs} />
      {url && r.tld_top && <TldSection fs={fs} />}
      {url && r.extra_test && (
        <Section title={`Extra test set: ${r.extra_test.name}`} help={`Metric: ${r.extra_test.metric}. Cleaned the same way as the main data.`}>
          <Table head={["Raw rows", "Valid", "Unique hosts", "Removed (domain in train)", "Kept"]}>
            <tr>
              {["raw_rows", "valid_rows", "unique_hosts", "removed_domain_in_train", "kept"].map((k) => (
                <td key={k} className={num}>{formatNumber(r.extra_test!.steps[k])}</td>
              ))}
            </tr>
          </Table>
        </Section>
      )}
    </div>
  );
}

function Summary({ fs }: { fs: FeatureSet }) {
  const r = fs.report;
  return (
    <section className="card">
      <div className="flex flex-wrap gap-6">
        <Stat label="Features" value={`${fs.feature_names.length} / ${r.n_candidates}`} />
        {Object.entries(r.rows).map(([split, n]) => (
          <Stat key={split} label={`${split.replace("_", " ")} rows`} value={formatNumber(n)} />
        ))}
        <div className="ml-auto text-right text-xs text-slate-500">
          <p>
            #{fs.dataset_id} {fs.dataset_name} · {fs.version_tag} · <strong>{fs.tag}</strong>
          </p>
          <p>Fitted on: {fs.config.fitted_on} · models planned: {fs.config.planned_models?.join(", ")}</p>
          <p>Built {formatDateTime(r.finished_at)}</p>
        </div>
      </div>
      <h3 className="mb-2 mt-4 text-sm font-semibold">Checks</h3>
      <div className="flex flex-wrap gap-2">
        {r.checks.map((c) => (
          <LeakageBadge key={c.id} check={c} />
        ))}
      </div>
      <p className="mt-3 text-xs text-slate-500">Scaling: {fs.config.scaling}</p>
    </section>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="text-2xl font-bold tabular-nums">{value}</p>
    </div>
  );
}

function StatsSection({ fs }: { fs: FeatureSet }) {
  const r = fs.report;
  const url = fs.task === "phishing_url";
  const [filter, setFilter] = useState("");
  const rows: FeatureStat[] = useMemo(
    () => r.stats.filter((s) => s.feature.toLowerCase().includes(filter.trim().toLowerCase())),
    [r.stats, filter],
  );
  const head = ["Feature", ...r.classes.map((c) => `${c}: median · % ≠ 0`)];
  if (url) head.push("Alone (balanced acc.)");
  return (
    <Section
      title="Statistics per class (training split)"
      help={
        "Median and the share of rows that are not zero, per class. Hover a cell for the mean." +
        (url ? " 'Alone' = the best balanced accuracy one threshold on this feature reaches by itself (0.5 = useless, 1.0 = a perfect shortcut)." : "")
      }
    >
      <input
        className="input-field mb-3 max-w-xs"
        placeholder="Filter features, e.g. SYN"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        aria-label="Filter features"
      />
      <Table head={head}>
        {rows.map((s) => (
          <tr key={s.feature}>
            <td className={`${td} font-mono text-xs`}>{s.feature}</td>
            {r.classes.map((c) => {
              const v = s.by_class[c];
              return (
                <td key={c} className={num} title={v ? `mean ${v.mean} · ${formatNumber(v.rows)} rows` : undefined}>
                  {v ? `${formatNumber(v.median)} · ${v.pct_nonzero}%` : "–"}
                </td>
              );
            })}
            {url && (
              <td className={`${num} ${(s.best_single_threshold ?? 0) >= SHORTCUT_LEVEL ? "font-bold text-red-600" : ""}`}>
                {s.best_single_threshold?.toFixed(2)}
              </td>
            )}
          </tr>
        ))}
      </Table>
    </Section>
  );
}

function TldSection({ fs }: { fs: FeatureSet }) {
  const tld = fs.config.tld_risk;
  return (
    <Section
      title="TLD risk (fitted on the training split)"
      help={`${tld?.encoding} Overall phishing share in train (prior): ${tld?.prior}.`}
    >
      <Table head={["Ending", "Training hosts", "Risk"]}>
        {fs.report.tld_top!.map((t) => (
          <tr key={t.tld}>
            <td className={`${td} font-mono text-xs`}>.{t.tld}</td>
            <td className={num}>{formatNumber(t.train_rows)}</td>
            <td className={num}>{t.risk.toFixed(3)}</td>
          </tr>
        ))}
      </Table>
      <p className="mt-2 text-xs text-slate-500">The 25 most common endings. The full table is stored with the feature set and reused by the Phishing Scanner.</p>
    </Section>
  );
}
