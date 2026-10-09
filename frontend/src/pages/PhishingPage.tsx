import { AlertTriangle, Bell, Info, Search, ShieldAlert, ShieldCheck, ShieldQuestion, Trash2 } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";

import type { IntelResult, IntelStatus, ScanResult, Verdict } from "../api/types";
import { Modal } from "../components/Modal";
import { PageHeader } from "../components/PageHeader";
import { ScoreGauge } from "../components/scanner/ScoreGauge";
import { useResetScans, useScanHistory, useScanUrl } from "../hooks/useScanner";
import { formatDateTime } from "../lib/format";
import { toast } from "../lib/toast";

const VERDICT_STYLE: Record<Verdict, { cls: string; Icon: typeof ShieldCheck }> = {
  Safe: { cls: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300", Icon: ShieldCheck },
  Suspicious: { cls: "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300", Icon: ShieldQuestion },
  Phishing: { cls: "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300", Icon: ShieldAlert },
};

const INTEL_STYLE: Record<IntelStatus, string> = {
  listed: "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300",
  not_listed: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300",
  unavailable: "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200",
  not_configured: "bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400",
};
const INTEL_LABEL: Record<IntelStatus, string> = {
  listed: "Listed",
  not_listed: "Not listed",
  unavailable: "Unavailable",
  not_configured: "Not configured",
};

/** Event times are naive (the event's own clock), so show them exactly as stored. */
const showEventTime = (t: string) => t.replace("T", " ").slice(0, 19);

function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const { cls, Icon } = VERDICT_STYLE[verdict];
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ${cls}`}>
      <Icon className="h-3 w-3" aria-hidden /> {verdict}
    </span>
  );
}

/** The FINAL verdict ("Safe (well-known domain)", "Phishing (OpenPhish listed)", or the model's). */
function FinalBadge({ text, large = false }: { text: string; large?: boolean }) {
  const base: Verdict = text.startsWith("Phishing") ? "Phishing" : text.startsWith("Safe") ? "Safe" : "Suspicious";
  const { cls, Icon } = VERDICT_STYLE[base];
  return (
    <span className={`inline-flex items-center gap-1 rounded-full font-semibold ${cls} ${large ? "px-3 py-1 text-sm" : "px-2 py-0.5 text-xs"}`}>
      <Icon className={large ? "h-4 w-4" : "h-3 w-3"} aria-hidden /> {text}
    </span>
  );
}

function IntelChip({ r }: { r: IntelResult }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${INTEL_STYLE[r.status]}`} title={r.detail}>
      {r.name}: {INTEL_LABEL[r.status]}
    </span>
  );
}

/**
 * Phishing Scanner (hackathon scope): scan one URL as text, see the model verdict with its
 * reasons NEXT TO the OpenPhish result, and the latest 50 scans.
 */
export function PhishingPage() {
  const [url, setUrl] = useState("");
  const [hostIp, setHostIp] = useState("");
  const [eventTime, setEventTime] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const scan = useScanUrl();
  const history = useScanHistory();
  const reset = useResetScans();
  const [resetOpen, setResetOpen] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  // Set synchronously on the first submit, so a second click or Enter in the same instant is
  // ignored even before React has re-rendered the disabled button.
  const inFlight = useRef(false);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!url.trim() || inFlight.current) return;
    inFlight.current = true;
    scan.mutate(
      { url: url.trim(), host_ip: hostIp.trim() || null, event_time: eventTime || null },
      {
        onSuccess: setResult,
        onError: (err) => toast.error(err.message),
        onSettled: () => {
          inFlight.current = false;
        },
      },
    );
  };

  const onReset = () =>
    reset.mutate(confirmText, {
      onSuccess: (r) => {
        toast.success(`Deleted ${r.scans_deleted} scans, ${r.alerts_deleted} alerts and ${r.analyses_deleted} network analyses. Models, datasets and the demo scenario were not touched.`);
        setResult(null);
        setResetOpen(false);
        setConfirmText("");
      },
      onError: (err) => toast.error(err.message),
    });

  return (
    <>
      <PageHeader
        title="Phishing Scanner"
        description="Check a link before you click it: model verdict, reasons and the OpenPhish blocklist side by side."
        help="The scanner reads the address TEXT only. It never opens, downloads or looks up the page. The model sees only the host name (e.g. login.example.com); the path and query are ignored on purpose. The score bands come from the active model on the Models page."
      />

      <form onSubmit={onSubmit} className="card mb-6 space-y-3">
        <div className="flex flex-wrap gap-3">
          <input
            className="input-field min-w-[260px] flex-1"
            placeholder="https://example.com/login"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            maxLength={2048}
            aria-label="URL to scan"
          />
          <button type="submit" className="btn-primary" disabled={scan.isPending || !url.trim()}>
            <Search className="h-4 w-4" aria-hidden /> {scan.isPending ? "Scanning..." : "Scan"}
          </button>
        </div>
        <div className="flex flex-wrap gap-3 text-sm">
          <label className="flex flex-col gap-1">
            <span className="text-xs text-slate-500">Host IP (optional): the machine that clicked or received the link</span>
            <input className="input-field w-64" placeholder="192.168.10.8" value={hostIp} onChange={(e) => setHostIp(e.target.value)} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-xs text-slate-500">Event time (optional, default now): no time-zone conversion</span>
            <input type="datetime-local" step={1} className="input-field w-64" value={eventTime} onChange={(e) => setEventTime(e.target.value)} />
          </label>
        </div>
      </form>

      {result && <ResultCard r={result} />}

      <section className="card overflow-x-auto">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-lg font-semibold">History (latest 50)</h2>
          <button type="button" className="btn-secondary px-2 py-1 text-xs" onClick={() => setResetOpen(true)}>
            <Trash2 className="h-3 w-3" aria-hidden /> Reset demo data
          </button>
        </div>
        {history.isLoading && <p className="text-sm text-slate-500">Loading...</p>}
        {history.data?.length === 0 && <p className="text-sm text-slate-500">No scans yet.</p>}
        {(history.data?.length ?? 0) > 0 && (
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Scanned</th>
                <th className="py-2 pr-3">Host scored</th>
                <th className="py-2 pr-3">Final verdict</th>
                <th className="py-2 pr-3">Model alone</th>
                <th className="py-2 pr-3 text-right">Score</th>
                <th className="py-2 pr-3">OpenPhish</th>
                <th className="py-2 pr-3">Host IP</th>
                <th className="py-2 pr-3">Event time</th>
                <th className="py-2">Alert</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-700">
              {history.data!.map((s) => (
                <tr key={s.id} className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50" onClick={() => setResult(s)}>
                  <td className="py-2 pr-3 text-xs">{formatDateTime(s.created_at)}</td>
                  <td className="max-w-[260px] truncate py-2 pr-3 font-mono text-xs" title={s.kind === "dns" ? "Found by live DNS watch (not typed)" : s.url}>
                    {s.kind === "dns" && <span className="mr-1 rounded bg-sky-100 px-1 py-0.5 font-sans text-[10px] font-medium text-sky-800 dark:bg-sky-900/50 dark:text-sky-200">live DNS</span>}
                    {s.hostname}
                  </td>
                  <td className="py-2 pr-3"><FinalBadge text={s.final_verdict} /></td>
                  <td className="py-2 pr-3"><VerdictBadge verdict={s.verdict} /></td>
                  <td className="py-2 pr-3 text-right tabular-nums">{(s.probability * 100).toFixed(1)}%</td>
                  <td className="py-2 pr-3 text-xs">{s.intel.openphish ? INTEL_LABEL[s.intel.openphish.status] : "-"}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{s.host_ip ?? "-"}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{showEventTime(s.event_time)}</td>
                  <td className="py-2 text-xs">{s.alert_id ? `#${s.alert_id}${(s.alert_hits ?? 1) > 1 ? ` (${s.alert_hits} clicks)` : ""}` : "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {resetOpen && (
        <Modal title="Reset demo data" onClose={() => setResetOpen(false)}>
          <p className="text-sm">
            This deletes <strong>every scan in the history, every alert (phishing and network) and every network
            analysis</strong>. Models, datasets, the registry and the exported demo scenario are not touched. It cannot be undone.
          </p>
          <label className="mt-3 flex flex-col gap-1 text-sm">
            <span className="text-xs text-slate-500">Type DELETE to confirm</span>
            <input className="input-field" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} autoFocus />
          </label>
          <div className="mt-4 flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setResetOpen(false)}>Cancel</button>
            <button type="button" className="btn-primary" disabled={confirmText !== "DELETE" || reset.isPending} onClick={onReset}>
              <Trash2 className="h-4 w-4" aria-hidden /> Delete scans and alerts
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

function ResultCard({ r }: { r: ScanResult }) {
  const openphish = r.intel.openphish;
  const others = Object.values(r.intel).filter((i) => i.provider !== "openphish");
  return (
    <section className="card mb-6">
      <div className="grid gap-6 md:grid-cols-[240px_1fr]">
        <div className="flex flex-col items-center">
          <FinalBadge text={r.final_verdict} large />
          <ScoreGauge probability={r.probability} safeCutoff={r.safe_cutoff} threshold={r.threshold} />
          {r.final_basis !== "model" && (
            <p className="text-center text-xs font-medium">
              Model alone: {(r.probability * 100).toFixed(0)}% → {r.verdict}
            </p>
          )}
          <p className="mt-2 text-center text-xs text-slate-500">
            Safe &lt; {r.safe_cutoff.toFixed(2)} · Suspicious · Phishing ≥ {r.threshold.toFixed(4)}
          </p>
          <p className="mt-1 text-xs text-slate-500">Latency {r.latency_ms.toFixed(0)} ms · {r.model_name}</p>
        </div>

        <div className="min-w-0 space-y-4">
          <div>
            <p className="text-xs uppercase text-slate-500">Host name actually scored</p>
            <p className="break-all font-mono text-base font-semibold">{r.hostname}</p>
            <p className="break-all text-xs text-slate-500">from: {r.url}</p>
            {r.reputation && <p className="mt-1 text-xs text-slate-500">Reputation: {r.reputation.detail}</p>}
            {r.final_basis === "org" && (
              <p className="mt-1 text-xs text-amber-700 dark:text-amber-300">
                Trusted because your organisation listed this domain (backend/config/org_trusted_domains.txt). This is a
                configurable allowlist, not a model fix: the model alone still says {r.verdict}.
              </p>
            )}
            {r.final_basis === "allowlist" && (
              <p className="mt-1 text-xs text-amber-700 dark:text-amber-300">
                Popular does not mean safe: phishing hosted on a popular service (e.g. a Google Form on docs.google.com)
                cannot be caught from the address alone.
              </p>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <p className="mb-1 text-xs uppercase text-slate-500">Model says</p>
              <VerdictBadge verdict={r.verdict} /> <span className="text-sm tabular-nums">{(r.probability * 100).toFixed(1)}% phishing</span>
            </div>
            <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
              <p className="mb-1 text-xs uppercase text-slate-500">OpenPhish says</p>
              {openphish && <IntelChip r={openphish} />}
              {openphish?.matched_url && <p className="mt-1 break-all text-xs text-slate-500">Feed entry: {openphish.matched_url}</p>}
              {openphish?.feed_collected_at && (
                <p className="mt-1 text-xs text-slate-500">
                  Local copy from {formatDateTime(openphish.feed_collected_at)} ({openphish.feed_size} URLs)
                </p>
              )}
              {openphish?.status === "unavailable" && <p className="mt-1 text-xs text-slate-500">{openphish.detail}</p>}
            </div>
          </div>

          {r.disagreement && (
            <p className="flex gap-2 rounded-lg bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden /> {r.disagreement}
            </p>
          )}
          {r.alert_id && (
            <p className="flex items-center gap-2 text-sm font-medium text-red-700 dark:text-red-300">
              <Bell className="h-4 w-4" aria-hidden /> Alert #{r.alert_id}{" "}
              {(r.alert_hits ?? 1) > 1 ? `updated (${r.alert_hits} clicks within 1 h)` : "created"}
              {r.host_ip && <> for host {r.host_ip}</>} at {showEventTime(r.event_time)}
            </p>
          )}

          <div>
            <p className="mb-1 text-xs uppercase text-slate-500">Why (top 5 reasons, strongest first)</p>
            {r.reasons.length === 0 && <p className="text-sm text-slate-500">{r.explanation_note ?? "No explanation available."}</p>}
            <ul className="space-y-1">
              {r.reasons.map((reason) => (
                <li key={reason.feature} className="flex gap-2 text-sm">
                  <span
                    className={`mt-0.5 shrink-0 rounded px-1.5 text-xs font-semibold ${
                      reason.direction === "phishing"
                        ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
                        : "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300"
                    }`}
                    title={`${reason.feature} = ${reason.value}, contribution ${reason.contribution} (log-odds)`}
                  >
                    {reason.direction === "phishing" ? "▲ risk" : "▼ risk"} · {reason.strength}
                  </span>
                  <span>{reason.sentence}</span>
                </li>
              ))}
            </ul>
          </div>

          {r.notes.length > 0 && (
            <ul className="space-y-1">
              {r.notes.map((n) => (
                <li key={n} className="flex gap-2 text-xs text-slate-500">
                  <Info className="h-3 w-3 shrink-0" aria-hidden /> {n}
                </li>
              ))}
            </ul>
          )}

          <div className="flex flex-wrap gap-2">
            {others.map((o) => <IntelChip key={o.provider} r={o} />)}
          </div>
        </div>
      </div>
    </section>
  );
}
