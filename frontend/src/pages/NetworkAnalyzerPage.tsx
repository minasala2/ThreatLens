import { AlertTriangle, Download, FileUp, Lock, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { API_URL } from "../api/client";
import type { AnalysisSource } from "../api/types";
import { JobProgress } from "../components/datasets/JobProgress";
import { AnalysisResults } from "../components/network/AnalysisResults";
import { LivePanel } from "../components/network/LivePanel";
import { PageHeader } from "../components/PageHeader";
import { ProgressBar } from "../components/ProgressBar";
import { useJob } from "../hooks/useJobs";
import { useAnalyses, useAnalysis, useExportScenario, useScenarioReport, useStartAnalysis } from "../hooks/useNetwork";
import { formatDateTime, formatNumber } from "../lib/format";
import { toast } from "../lib/toast";
import { uploadThen } from "../lib/upload";

// Evaluation runs on the 658k-row test split must not flood the alert table; the scenario is
// the demo, so it should raise alerts. Uploaded files are "real" traffic: alerts on.
const ALERTS_DEFAULT: Record<AnalysisSource, boolean> = { test_split: false, scenario: true, upload: true };

const SOURCES: { id: AnalysisSource; label: string; hint: string }[] = [
  { id: "upload", label: "Upload a flow CSV", hint: "CIC-IDS2017 columns: Source/Destination IP and Port, Protocol, Timestamp and the model's feature columns. A 'Label' column is optional (enables evaluation)." },
  { id: "test_split", label: "Test split (server)", hint: "The cleaned test split the active model was evaluated on in Phase 4 (658,513 flows). Use it to check the model reproduces its test macro-F1." },
  { id: "scenario", label: "Demo scenario (server)", hint: "All flows of the infiltration victim 192.168.10.8 on 2017-07-06 14:00-16:00." },
];

const LATER_TABS = ["PCAP", "Lab builder"];

/**
 * Network Analyzer (hackathon scope, Mode A only): analyse a flow file with the active network
 * model AND the rule detectors, compare with labels when present, and raise grouped alerts.
 */
export function NetworkAnalyzerPage() {
  const analyses = useAnalyses();
  const [selected, setSelected] = useState<number | null>(null);
  const current = selected ?? analyses.data?.[0]?.id ?? null;
  const analysis = useAnalysis(current);
  const [tab, setTab] = useState<"flows" | "live">("flows");
  const tabClass = (on: boolean) =>
    `-mb-px border-b-2 px-3 py-2 text-sm font-medium ${on
      ? "border-indigo-600 text-indigo-700 dark:border-indigo-400 dark:text-indigo-300"
      : "border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"}`;

  return (
    <>
      <PageHeader
        title="Network Analyzer"
        description="Detect DoS/DDoS, brute force and port scans in network flows with the active model and simple rules."
        help="Each row of a flow file is one conversation between two machines (CICFlowMeter flow). The model judges each flow alone; the rules look at many flows from one source per minute. The page never loads all flows: tables are fetched page by page from the server."
      />

      <div role="tablist" className="mb-4 flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800">
        <button type="button" role="tab" aria-selected={tab === "flows"} className={tabClass(tab === "flows")} onClick={() => setTab("flows")}>
          Flow analysis
        </button>
        <button type="button" role="tab" aria-selected={tab === "live"} className={tabClass(tab === "live")} onClick={() => setTab("live")}>
          Live (rules only)
        </button>
        {LATER_TABS.map((t) => (
          <button key={t} type="button" role="tab" aria-selected={false} disabled title="After the hackathon" className="-mb-px flex cursor-not-allowed items-center gap-1 border-b-2 border-transparent px-3 py-2 text-sm text-slate-400">
            <Lock className="h-3 w-3" aria-hidden /> {t} <span className="text-[10px]">(after the hackathon)</span>
          </button>
        ))}
      </div>

      {tab === "live" && <LivePanel />}
      {tab === "flows" && (
    <>
      <StartPanel onStarted={(id) => setSelected(id)} />

      {analyses.data && analyses.data.length > 0 && (
        <div className="card mb-6">
          <h2 className="mb-2 font-semibold">Analyses</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-slate-500">
                  <th className="pr-3">#</th>
                  <th className="pr-3">Source</th>
                  <th className="pr-3">Status</th>
                  <th className="pr-3">Flows</th>
                  <th className="pr-3">Flagged</th>
                  <th className="pr-3">Alerts</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {analyses.data.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(a.id)}
                    className={`cursor-pointer border-t border-slate-100 tabular-nums hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50 ${a.id === current ? "bg-indigo-50 dark:bg-indigo-950/40" : ""}`}
                  >
                    <td className="pr-3">{a.id}</td>
                    <td className="pr-3">{a.source_name}</td>
                    <td className="pr-3">{a.status}</td>
                    <td className="pr-3">{formatNumber(a.rows_total)}</td>
                    <td className="pr-3">{formatNumber(a.rows_flagged)}</td>
                    <td className="pr-3">{a.create_alerts ? "on" : "off"}</td>
                    <td>{formatDateTime(a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {analysis.data && (analysis.data.status === "queued" || analysis.data.status === "running") && analysis.data.job_id && (
        <div className="card mb-6">
          <JobProgress jobId={analysis.data.job_id} title={`Analysis #${analysis.data.id}`} />
        </div>
      )}
      {analysis.data?.status === "failed" && (
        <p className="card mb-6 flex items-start gap-2 text-sm text-red-700 dark:text-red-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> Analysis #{analysis.data.id} failed: {analysis.data.error}
        </p>
      )}
      {analysis.data?.status === "done" && <AnalysisResults analysis={analysis.data} />}
      {analyses.data?.length === 0 && (
        <p className="text-sm text-slate-500">No analyses yet: pick a source above and click Analyse.</p>
      )}
    </>
      )}
    </>
  );
}

function StartPanel({ onStarted }: { onStarted: (analysisId: number) => void }) {
  const [source, setSource] = useState<AnalysisSource>("scenario");
  const [createAlerts, setCreateAlerts] = useState(ALERTS_DEFAULT.scenario);
  const [file, setFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const start = useStartAnalysis();
  const inFlight = useRef(false); // ignore a second click while the first is still starting

  useEffect(() => setCreateAlerts(ALERTS_DEFAULT[source]), [source]);

  const run = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      let started;
      if (source === "upload") {
        if (!file) return;
        const controller = new AbortController();
        setUploadProgress(0);
        started = await uploadThen(file, setUploadProgress, controller.signal, (uploadId) =>
          start.mutateAsync({ source, upload_id: uploadId, create_alerts: createAlerts }),
        );
      } else {
        started = await start.mutateAsync({ source, create_alerts: createAlerts });
      }
      onStarted(started.analysis_id);
      toast.success(`Analysis #${started.analysis_id} started.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      inFlight.current = false;
      setUploadProgress(null);
    }
  };

  const hint = SOURCES.find((s) => s.id === source)!.hint;
  return (
    <div className="card mb-6 space-y-4">
      <h2 className="font-semibold">1. Choose the flows</h2>
      <div className="flex flex-wrap gap-4 text-sm">
        {SOURCES.map((s) => (
          <label key={s.id} className="flex items-center gap-2">
            <input type="radio" name="analysis-source" checked={source === s.id} onChange={() => setSource(s.id)} />
            {s.label}
          </label>
        ))}
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">{hint}</p>

      {source === "upload" && (
        <label className="flex flex-wrap items-center gap-3 text-sm">
          <FileUp className="h-4 w-4" aria-hidden />
          <input type="file" accept=".csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} aria-label="Flow CSV file" />
        </label>
      )}
      {source === "scenario" && <ScenarioPanel />}

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={createAlerts} onChange={(e) => setCreateAlerts(e.target.checked)} />
        Create alerts
        <span className="text-xs text-slate-500">(flagged flows are grouped per source with a 5-minute gap)</span>
      </label>
      {source === "test_split" && createAlerts && (
        <p className="flex items-start gap-2 rounded-lg bg-amber-50 p-2 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          This is an evaluation run on 658,513 labelled flows. With alerts on it adds about 25 alerts to the alert table
          (and to the Phase 8 dashboard). Usually leave this off.
        </p>
      )}

      {uploadProgress !== null && (
        <div className="flex items-center gap-2">
          <ProgressBar value={Math.round(uploadProgress * 100)} status="running" label="Upload progress" />
          <span className="w-10 text-right text-xs tabular-nums">{Math.round(uploadProgress * 100)}%</span>
        </div>
      )}
      <button type="button" className="btn-primary" onClick={run} disabled={start.isPending || uploadProgress !== null || (source === "upload" && !file)}>
        <Play className="h-4 w-4" aria-hidden /> Analyse
      </button>
    </div>
  );
}

function ScenarioPanel() {
  const report = useScenarioReport();
  const exportJob = useExportScenario();
  const [jobId, setJobId] = useState<number | null>(null);
  const job = useJob(jobId);
  const r = report.data?.report;

  useEffect(() => {
    if (job.data?.status === "succeeded") void report.refetch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job.data?.status]);

  return (
    <div className="space-y-3 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          className="btn-secondary"
          disabled={exportJob.isPending || (job.data !== undefined && ["queued", "running"].includes(job.data.status))}
          onClick={() => exportJob.mutate(undefined, { onSuccess: (s) => setJobId(s.job_id), onError: (e) => toast.error(e.message) })}
        >
          {r ? "Export demo scenario again" : "Export demo scenario"}
        </button>
        {r && (
          <a className="btn-secondary" href={`${API_URL}/network/scenario/download.csv`}>
            <Download className="h-4 w-4" aria-hidden /> Download scenario CSV
          </a>
        )}
      </div>
      {jobId !== null && <JobProgress jobId={jobId} title="Scenario export" />}
      {r ? (
        <>
          <p className="text-sm">
            <strong>{formatNumber(r.rows)}</strong> flows of {r.victim} ({r.window[0]} to {r.window[1].slice(11)}) from {r.source}:{" "}
            {formatNumber(r.victim_as_source)} as source, {formatNumber(r.victim_as_destination)} as destination. Peak:{" "}
            <strong>{formatNumber(r.peak_ports_per_minute)} ports</strong> in the minute {r.peak_minute} ({r.port_scan_windows} minutes above 50 ports).
          </p>
          <table className="text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500">
                <th className="pr-6">Split</th>
                <th className="pr-6">Original label</th>
                <th>Flows</th>
              </tr>
            </thead>
            <tbody>
              {r.by_split_label.map((x) => (
                <tr key={`${x.split}-${x.label}`} className="tabular-nums">
                  <td className="pr-6">{x.split}</td>
                  <td className="pr-6">{x.label}</td>
                  <td>{formatNumber(x.rows)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="flex items-start gap-2 rounded-lg bg-amber-50 p-2 text-sm text-amber-900 dark:bg-amber-950 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {r.note}
          </p>
        </>
      ) : (
        <p className="text-sm text-slate-500">Not exported yet: click "Export demo scenario" (takes a few seconds).</p>
      )}
    </div>
  );
}
