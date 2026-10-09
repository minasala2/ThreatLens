// What an alert's stored evidence says, in plain words. Shared by the incident timeline and the
// Alerts page drawer. Only shows what the detectors already saved (no new lookups).

import type { Alert } from "../../api/types";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-2 text-sm">
      <dt className="w-36 shrink-0 text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

const pct = (v: number | null | undefined) => (v === null || v === undefined ? "-" : `${Math.round(v * 100)} %`);

export function PhishingEvidence({ alert }: { alert: Alert }) {
  const e = alert.evidence;
  const op = e.openphish;
  return (
    <dl className="space-y-1">
      <Row label="URL"><span className="font-mono text-xs">{e.url ?? "-"}</span></Row>
      <Row label="Model score">{pct(alert.score)} ({e.verdict ?? "-"}{e.threshold !== undefined ? `, threshold ${pct(e.threshold)}` : ""})</Row>
      <Row label="Raised by">{{ model: "the model", intel: "OpenPhish", "model+intel": "the model and OpenPhish" }[e.trigger ?? "model"]}</Row>
      <Row label="OpenPhish">{op ? (op.status === "listed" ? "Listed" : op.status === "not_listed" ? "Not listed" : op.status) : "-"}</Row>
      <Row label="Clicks counted">{alert.hit_count} (scans {e.scan_ids?.map((id) => `#${id}`).join(", ") ?? "-"})</Row>
      {e.model_name && <Row label="Model">{e.model_name}</Row>}
    </dl>
  );
}

export function NetworkEvidence({ alert }: { alert: Alert }) {
  const e = alert.evidence;
  const ports = e.top_dst_ports?.map((p) => `${p.port} (${p.count.toLocaleString()})`).join(", ");
  const dsts = Object.entries(e.dst_ips ?? {}).slice(0, 5).map(([ip, n]) => `${ip} (${n.toLocaleString()})`).join(", ");
  const brute = e.during_scan ?? [];
  return (
    <dl className="space-y-1">
      <Row label="Host role">
        {e.host_role === "originator"
          ? `originator: ${alert.host_ip} started this traffic`
          : `target: ${alert.host_ip} received this traffic`}
      </Row>
      <Row label="Source -> dest.">{alert.src_ip ?? "-"} -&gt; {alert.dst_ip ?? "-"} (most common)</Row>
      <Row label="Flows">{e.flow_count?.toLocaleString() ?? "-"}</Row>
      {ports && <Row label="Top dest. ports">{ports}</Row>}
      {dsts && <Row label="Top destinations">{dsts}</Row>}
      {e.rule && (
        <Row label="Rule">
          peak {e.rule.peak.toLocaleString()} per minute at {e.rule.peak_window} (fires above {e.rule.threshold}), {e.rule.windows} minute(s)
        </Row>
      )}
      {e.mean_confidence !== undefined && e.mean_confidence !== null && <Row label="Model confidence">{pct(e.mean_confidence)} (mean)</Row>}
      {alert.source === "ids-rule" && <Row label="Confirmed by ML">{e.confirmed_by_ml ? "yes" : "no (rule only)"}</Row>}
      {brute.length > 0 && (
        <Row label="During the scan">
          {brute.length} brute-force burst(s) to port 21/22: {brute.reduce((n, b) => n + b.flows, 0).toLocaleString()} flows, up to{" "}
          {Math.max(...brute.map((b) => b.peak_flows_per_minute))} per minute
        </Row>
      )}
      <Row label="Analyses">{e.analysis_ids?.map((id) => `#${id}`).join(", ") ?? "-"}</Row>
    </dl>
  );
}

export function AlertEvidence({ alert }: { alert: Alert }) {
  return alert.source === "phishing" ? <PhishingEvidence alert={alert} /> : <NetworkEvidence alert={alert} />;
}
