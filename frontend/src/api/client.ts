// The one place that talks to the backend. Every page uses these typed functions,
// so URLs, headers and error handling are written only once.

import type { AlertDetail, AlertFilters, AlertPage, AlertStatus, AnalysisSource, ApiKey, BlockedItem, BlocklistStatus, DashboardSummary, DatasetDetail, DatasetPatch, DatasetProfile, DatasetSummary, DataSource, EligibleRun, Experiment, ExperimentIn, ExperimentStarted, ExperimentSummary, FeatureSet, FeatureSetStarted, FeatureSetSummary, FeatureSource, FlowPage, Health, IncidentDetail, IncidentPage, IncidentStatus, Job, JobSummary, LiveInterfaces, LiveStatus, ModelDetail, ModelRecord, NetworkAnalysis, NetworkAnalysisSummary, Preset, Preview, ProtectionAdapter, ProtectionStatus, RebuildResult, Recipe, Run, ScanResult, ScanUrlInput, ScenarioReport, Started, ThresholdCurve, ThresholdPoint, TrainingOptions, UiMode, UploadInit } from "./types";

export const API_URL: string = import.meta.env.VITE_API_URL ?? "http://localhost:8000/api";

/** An error with a message that is safe to show to the user. */
export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number, // 0 = could not reach the server at all
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init: RequestInit = {}, timeoutMs = 8000): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...init.headers },
      // Without a timeout a hung server would leave the GUI waiting forever. A caller's own
      // signal (e.g. the upload "Cancel" button) can abort the request too.
      signal: init.signal
        ? AbortSignal.any([AbortSignal.timeout(timeoutMs), init.signal])
        : AbortSignal.timeout(timeoutMs),
    });
  } catch {
    if (init.signal?.aborted) throw new ApiError("Cancelled.", 0);
    throw new ApiError("Cannot reach the backend. Is it running? (start it with start.bat)", 0);
  }

  if (!response.ok) {
    // The backend always answers errors as {"detail": "<readable message>"}.
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body: unknown = await response.json();
      if (body && typeof body === "object" && "detail" in body && typeof body.detail === "string") {
        detail = body.detail;
      }
    } catch {
      // body was not JSON; keep the status text
    }
    throw new ApiError(detail, response.status);
  }
  if (response.status === 204) return undefined as T; // "No Content", e.g. after DELETE
  return (await response.json()) as T;
}

const post = <T>(path: string, body: unknown = {}) =>
  request<T>(path, { method: "POST", body: JSON.stringify(body) });

const patch = <T>(path: string, body: unknown) =>
  request<T>(path, { method: "PATCH", body: JSON.stringify(body) });

/** {a: 1, b: undefined, c: ""} -> "?a=1" (empty filters are left out). */
function query(params: object): string {
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== "");
  return entries.length ? `?${new URLSearchParams(entries.map(([k, v]) => [k, String(v)]))}` : "";
}

export const api = {
  health: () => request<Health>("/health", {}, 5000),

  listJobs: (limit = 20) => request<JobSummary[]>(`/jobs?limit=${limit}`),
  getJob: (id: number) => request<Job>(`/jobs/${id}`),
  startDemoJob: (seconds = 20) =>
    request<Job>("/jobs/demo", { method: "POST", body: JSON.stringify({ seconds }) }),
  cancelJob: (id: number) => request<Job>(`/jobs/${id}/cancel`, { method: "POST" }),

  // ----- Dataset Hub -----
  listDatasets: () => request<DatasetSummary[]>("/datasets"),
  getDataset: (id: number) => request<DatasetDetail>(`/datasets/${id}`),
  getProfile: (id: number) => request<DatasetProfile>(`/datasets/${id}/profile`, {}, 30_000),
  getPreview: (id: number, offset: number, limit: number) =>
    request<Preview>(`/datasets/${id}/preview?offset=${offset}&limit=${limit}`, {}, 30_000),
  updateDataset: (id: number, patch: DatasetPatch) =>
    request<DatasetDetail>(`/datasets/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  deleteDataset: (id: number) => request<void>(`/datasets/${id}`, { method: "DELETE" }),
  reprofile: (id: number) => post<Started>(`/datasets/${id}/profile`),
  listPresets: () => request<Preset[]>("/datasets/presets"),
  listSources: () => request<DataSource[]>("/datasets/sources"),
  registerPath: (path: string, name?: string) => post<Started>("/datasets/register-path", { path, name }),
  importSource: (source: string, limit?: number) =>
    post<Started>(`/datasets/import/${source}`, limit ? { limit } : {}),
  buildPhishingUrls: (body: {
    phishing_dataset_ids: number[];
    benign_dataset_id: number;
    ratio: number;
    seed?: number;
    name?: string;
  }) => post<Started>("/datasets/build-phishing-urls", body),

  // ----- Cleaning Studio -----
  listRecipes: (datasetId: number) => request<Recipe[]>(`/cleaning/recipes?dataset_id=${datasetId}`),
  runCleaning: (datasetId: number, recipeId: string) =>
    post<Started>("/cleaning/run", { dataset_id: datasetId, recipe_id: recipeId }),

  // ----- Features -----
  listFeatureSources: () => request<FeatureSource[]>("/feature-sets/sources"),
  listFeatureSets: () => request<FeatureSetSummary[]>("/feature-sets"),
  getFeatureSet: (id: number) => request<FeatureSet>(`/feature-sets/${id}`, {}, 30_000),
  startFeatureSet: (versionId: number, extraTestDatasetId?: number | null) =>
    post<FeatureSetStarted>("/feature-sets", {
      version_id: versionId,
      extra_test_dataset_id: extraTestDatasetId ?? null,
    }),

  // ----- Training Studio -----
  trainingOptions: () => request<TrainingOptions>("/training/options"),
  startExperiment: (body: ExperimentIn) => post<ExperimentStarted>("/experiments", body),
  listExperiments: () => request<ExperimentSummary[]>("/experiments"),
  getExperiment: (id: number) => request<Experiment>(`/experiments/${id}`),
  getRun: (id: number) => request<Run>(`/runs/${id}`, {}, 30_000),
  compareRuns: (ids: number[]) => request<Run[]>(`/runs/compare?ids=${ids.join(",")}`, {}, 30_000),

  // ----- Phishing Scanner -----
  scanUrl: (input: ScanUrlInput) => post<ScanResult>("/scan/url", input),
  scanHistory: (limit = 50) => request<ScanResult[]>(`/scan/history?limit=${limit}`),
  resetScans: (confirm: string) =>
    post<{ scans_deleted: number; alerts_deleted: number; analyses_deleted: number }>("/scan/reset", { confirm }),

  // ----- Network Analyzer -----
  startAnalysis: (body: { source: AnalysisSource; upload_id?: string; create_alerts: boolean }) =>
    post<{ analysis_id: number; job_id: number }>("/network/analyses", body),
  listAnalyses: () => request<NetworkAnalysisSummary[]>("/network/analyses"),
  getAnalysis: (id: number) => request<NetworkAnalysis>(`/network/analyses/${id}`, {}, 30_000),
  analysisFlows: (id: number, q: { flaggedOnly: boolean; pred: string; rule: boolean; page: number; size: number }) =>
    request<FlowPage>(
      `/network/analyses/${id}/flows?flagged_only=${q.flaggedOnly}&rule=${q.rule}&page=${q.page}&size=${q.size}` +
        (q.pred ? `&pred=${encodeURIComponent(q.pred)}` : ""),
      {},
      30_000,
    ),
  scenarioReport: () => request<{ report: ScenarioReport | null }>("/network/scenario"),
  exportScenario: () => post<{ job_id: number }>("/network/scenario/export"),

  // ----- Live mode, rules only (live-lite) -----
  liveInterfaces: () => request<LiveInterfaces>("/live/interfaces", {}, 20_000), // first scapy import is slow
  liveStatus: () => request<LiveStatus>("/live/status"),
  liveStart: (iface: string, home_net: string[], watch_dns: boolean, dns_iface: string | null) =>
    request<LiveStatus>("/live/start", { method: "POST", body: JSON.stringify({ iface, home_net, watch_dns, dns_iface }) }, 60_000), // DNS watch loads the 50k Tranco table
  liveStop: () => request<LiveStatus>("/live/stop", { method: "POST" }, 20_000),
  liveCheck: () => post<LiveStatus>("/live/check"),
  // ----- Blocklist (blocked websites and email addresses) -----
  blocklist: () => request<{ items: BlockedItem[]; status: BlocklistStatus }>("/blocklist"),
  addBlocked: (kind: "site" | "email", value: string, reason = "", added_from = "manual") =>
    post<{ item: BlockedItem; warning: string | null }>("/blocklist", { kind, value, reason, added_from }),
  removeBlocked: (id: number) => request<{ removed: number; warning: string | null }>(`/blocklist/${id}`, { method: "DELETE" }),
  resyncBlocklist: () => post<{ warning: string | null; status: BlocklistStatus }>("/blocklist/resync", {}),
  checkBlockedText: (text: string) => post<{ blocked_addresses: string[]; alert_ids: number[] }>("/blocklist/check-text", { text }),
  // ----- Simple mode: one-click protection, mode and adapter choice -----
  getUiMode: () => request<{ mode: UiMode }>("/settings/ui-mode"),
  setUiMode: (mode: UiMode) => request<{ mode: UiMode }>("/settings/ui-mode", { method: "PUT", body: JSON.stringify({ mode }) }),
  protectionAdapter: () => request<ProtectionAdapter>("/settings/protection-adapter"),
  setProtectionAdapter: (iface: string) =>
    request<ProtectionAdapter>("/settings/protection-adapter", { method: "PUT", body: JSON.stringify({ iface }) }),
  resetProtectionAdapter: () => request<ProtectionAdapter>("/settings/protection-adapter", { method: "DELETE" }),
  protectionStatus: () => request<ProtectionStatus>("/protection/status"),
  protectionStart: () => request<ProtectionStatus>("/protection/start", { method: "POST" }, 60_000),
  protectionStop: () => request<ProtectionStatus>("/protection/stop", { method: "POST" }, 20_000),

  // ----- Model Registry -----
  listModels: () => request<ModelRecord[]>("/models"),
  eligibleRuns: () => request<EligibleRun[]>("/models/eligible-runs"),
  getModel: (id: number) => request<ModelDetail>(`/models/${id}`),
  registerRun: (runId: number, name?: string) => post<{ job_id: number; run_id: number }>("/models", { run_id: runId, name }),
  // Activation loads the model and runs the smoke test: a big model can take a few seconds.
  activateModel: (id: number) =>
    request<{ model: ModelRecord; smoke_rows_checked: number }>(`/models/${id}/activate`, { method: "POST" }, 60_000),
  thresholdCurve: (id: number) => request<ThresholdCurve>(`/models/${id}/threshold-curve`),
  saveThreshold: (id: number, threshold: number) =>
    request<{ model: ModelRecord; point: ThresholdPoint }>(`/models/${id}/threshold`, {
      method: "PUT",
      body: JSON.stringify({ threshold }),
    }),

  // ----- Chunked upload (see lib/upload.ts) -----
  uploadInit: (filename: string, size_bytes: number) =>
    post<UploadInit>("/uploads/init", { filename, size_bytes }),
  uploadChunk: (uploadId: string, index: number, chunk: Blob, signal?: AbortSignal) =>
    request<{ received: number; total_chunks: number }>(
      `/uploads/${uploadId}/chunk?index=${index}`,
      { method: "PUT", body: chunk, headers: { "Content-Type": "application/octet-stream" }, signal },
      120_000, // a 10 MB chunk on a slow disk can take a while
    ),
  uploadComplete: (uploadId: string, name?: string) => post<Started>(`/uploads/${uploadId}/complete`, { name }),
  uploadAbort: (uploadId: string) => request<void>(`/uploads/${uploadId}`, { method: "DELETE" }),

  // ----- Alerts, incidents, dashboard (Phase 8) -----
  listAlerts: (filters: AlertFilters) => request<AlertPage>(`/alerts${query(filters)}`),
  getAlert: (id: number) => request<AlertDetail>(`/alerts/${id}`),
  setAlertStatus: (id: number, status: AlertStatus) => patch<AlertDetail>(`/alerts/${id}`, { status }),
  listIncidents: (status?: IncidentStatus, page = 1, size = 50) =>
    request<IncidentPage>(`/incidents${query({ status, page, size })}`),
  getIncident: (id: number) => request<IncidentDetail>(`/incidents/${id}`),
  setIncidentStatus: (id: number, status: IncidentStatus) => patch<IncidentDetail>(`/incidents/${id}`, { status }),
  addIncidentNote: (id: number, text: string) => post<IncidentDetail>(`/incidents/${id}/notes`, { text }),
  // A rebuild re-reads every alert; give it longer than the default 8 s.
  rebuildIncidents: () => request<RebuildResult>("/incidents/rebuild", { method: "POST" }, 60_000),
  dashboardSummary: () => request<DashboardSummary>("/dashboard/summary"),

  // ----- Settings: API keys (write-only) -----
  listApiKeys: () => request<ApiKey[]>("/settings/api-keys"),
  saveApiKey: (name: string, value: string) =>
    request<ApiKey>(`/settings/api-keys/${name}`, { method: "PUT", body: JSON.stringify({ value }) }),
  deleteApiKey: (name: string) => request<ApiKey>(`/settings/api-keys/${name}`, { method: "DELETE" }),
};
