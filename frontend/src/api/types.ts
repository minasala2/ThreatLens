// TypeScript mirrors of the backend's Pydantic schemas (backend/app/schemas/).
// If you change a schema in Python, change it here too.

export interface Health {
  status: "ok" | "degraded";
  version: string;
  db: string;
  time: string; // ISO timestamp in UTC
}

export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface JobSummary {
  id: number;
  type: string;
  status: JobStatus;
  progress: number; // 0-100
  message: string;
  params: Record<string, unknown>;
  result: Record<string, unknown> | null;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Job extends JobSummary {
  logs: string;
}

// ----- Dataset Hub (Phase 1) -----------------------------------------------------------------

export type DatasetType = "network_flow" | "phishing_url" | "phishing_text" | "unknown";
export type DatasetStatus = "queued" | "ingesting" | "profiling" | "cleaning" | "ready" | "failed" | "cancelled";

export interface DatasetSummary {
  id: number;
  name: string;
  type: DatasetType;
  preset: string | null;
  label_column: string | null;
  source: string;
  status: DatasetStatus;
  confirmed: boolean;
  error: string | null;
  job_id: number | null;
  rows: number | null;
  size_bytes: number | null;
  version_count: number;
  created_at: string;
  updated_at: string;
}

export interface DatasetVersion {
  id: number;
  dataset_id: number;
  tag: string;
  parent_version_id: number | null;
  recipe: Record<string, unknown> | null;
  split_strategy: string | null;
  seed: number | null;
  row_counts: Record<string, number>;
  columns: string[];
  size_bytes: number;
  report: Record<string, unknown> | null;
  created_at: string;
}

export interface Detection {
  type?: DatasetType;
  preset?: string | null;
  label_column?: string | null;
  confidence?: "high" | "medium" | "low";
  reasons?: string[];
}

export interface DatasetDetail extends DatasetSummary {
  provenance: Record<string, unknown>;
  detection: Detection;
  columns: string[];
  versions: DatasetVersion[];
}

/** A table cell from the backend: numbers, text, null, or "Infinity" for infinite values. */
export type Cell = string | number | boolean | null;

export interface ColumnStat {
  name: string;
  dtype: string;
  missing: number;
  missing_pct: number;
  infinite: number | null;
  unique: number;
  unique_capped: boolean; // true = at least `unique` distinct values (counting stopped)
  min: Cell;
  max: Cell;
}

export interface LabelInfo {
  column: string;
  too_many: boolean;
  distinct: number;
  counts: Record<string, number>;
  imbalance_ratio: number | null;
}

export interface DatasetProfile {
  version_id: number;
  tag: string;
  label_column: string | null;
  rows: number;
  columns: number;
  parquet_bytes: number;
  numeric_columns: number;
  total_missing: number;
  total_infinite: number;
  duplicate_rate: number;
  duplicate_rate_features: number;
  empty_rows: number;
  sample_rows: number;
  unique_cap: number;
  column_stats: ColumnStat[];
  labels: LabelInfo | null;
  head: { columns: string[]; rows: Cell[][] };
}

export interface Preview {
  columns: string[];
  rows: Cell[][];
  offset: number;
  total_rows: number;
}

export interface Preset {
  id: string;
  name: string;
  type: DatasetType;
  label_column: string;
  notes: string;
}

export interface DataSource {
  id: string;
  name: string;
  label: string;
  key: "none" | "optional" | "required";
  key_configured: boolean;
  description: string;
  licence: string;
  default_limit: number | null;
  max_limit: number | null;
}

/** Answer of every "start something" call: the new dataset and the job working on it. */
export interface Started {
  dataset_id: number;
  job_id: number;
}

export interface UploadInit {
  upload_id: string;
  filename: string;
  size_bytes: number;
  chunk_bytes: number;
  total_chunks: number;
}

export interface DatasetPatch {
  name?: string;
  type?: DatasetType;
  label_column?: string | null;
  preset?: string | null;
  confirmed?: boolean;
}

export interface ApiKey {
  name: string;
  label: string;
  help: string;
  signup_url: string;
  configured: boolean;
  origin: "settings" | "env" | null;
  updated_at: string | null;
}

export const ACTIVE_STATUSES: JobStatus[] = ["queued", "running"];

export function isActive(status: JobStatus): boolean {
  return ACTIVE_STATUSES.includes(status);
}

export const DATASET_BUSY: DatasetStatus[] = ["queued", "ingesting", "profiling", "cleaning"];

// ----- Cleaning Studio (Phase 2) -----

export interface Recipe {
  id: string;
  name: string;
  kind: DatasetType;
  recommended: boolean;
  split: { strategy: string; train_fraction: number };
  seed: number;
  label_map?: Record<string, string> | null;
  identifier_columns?: string[] | null;
  timestamp?: { column: string; day_first: boolean; pm_if_hour_below: number; valid_hours: number[] } | null;
  labels?: string[] | null;
}

export interface CleaningStep {
  step: string;
  label: string;
  rows_before: number;
  removed: number;
  rows_after: number;
  holdout_rows?: number; // network only: hold-out (Infiltration) rows kept after this step
  details: Record<string, unknown>;
}

export interface SplitRow {
  class: string;
  label?: string;
  file?: string;
  train: number;
  test: number;
  few_test_rows: boolean;
}

export interface LeakageCheck {
  id: string;
  name: string;
  value: number;
  passed: boolean;
  explanation: string;
}

export interface ScenarioIp {
  ip: string;
  rows: number;
  internal: boolean;
}

export interface ScenarioVictim {
  ip: string;
  files: string[];
  flows_originated: number;
  distinct_destination_ips: number;
  distinct_destination_ports: number;
  label_breakdown: Record<string, number>;
  other_labels: Record<string, number>;
  max_distinct_ports_in_one_minute: number;
  busiest_minute: string | null;
}

export interface ScenarioCheck {
  available: boolean;
  reason?: string;
  rows?: number;
  time_first?: string;
  time_last?: string;
  source_ips?: ScenarioIp[];
  destination_ips?: ScenarioIp[];
  destination_ports?: Record<string, number>;
  window?: string;
  victims?: ScenarioVictim[];
  non_finite_rows?: number;
  identical_to_train_or_test_rows?: number;
}

export interface TimestampFileStats {
  file: string;
  formats: Record<string, number>;
  shifted_to_pm: number;
  rows: number;
  first: string;
  last: string;
}

export interface CleaningReport {
  kind: DatasetType;
  recipe_id: string;
  finished_at: string;
  steps: CleaningStep[];
  row_counts: Record<string, number>;
  columns: {
    feature_columns: string[];
    identifier_columns: string[];
    helper_columns: string[];
    label_column: string;
    rename_map: Record<string, string>;
    dropped_columns: string[];
    note?: string;
  };
  labels?: { label: string; rows: number; target: string }[];
  timestamps?: { rule: string; files: TimestampFileStats[] };
  conflicts?: { feature_patterns: number; rows: number; by_label: Record<string, number> };
  split: {
    strategy: string;
    train_fraction: number;
    seed: number;
    by_class: SplitRow[];
    by_label: SplitRow[];
    min_test_rows: number;
    domains?: { train: number; test: number };
  };
  leakage: LeakageCheck[];
  scenario?: ScenarioCheck;
  // Host-only URL recipes (PhiUSIIL): per-class signals on the raw URLs and on the cleaned hosts.
  shortcut_check?: { before: ShortcutRow[]; after: ShortcutRow[] };
  label_map?: Record<string, string>;
  warnings: string[];
}

export interface ShortcutRow {
  class: string;
  rows: number;
  pct_path: number;
  pct_query: number;
  pct_https: number;
  pct_www: number;
  median_length: number;
}

// ----- Features (Phase 3) -----
export type FeatureTask = "network" | "phishing_url" | "phishing_text";

export interface FeatureSource {
  version_id: number;
  version_tag: string;
  dataset_id: number;
  dataset_name: string;
  dataset_type: DatasetType;
  task: FeatureTask;
  row_counts: Record<string, number>;
  created_at: string;
  feature_sets: number;
}

export interface FeatureSetStarted {
  version_id: number;
  job_id: number;
}

export interface FeatureSetSummary {
  id: number;
  tag: string;
  task: FeatureTask;
  dataset_version_id: number;
  version_tag: string;
  dataset_id: number;
  dataset_name: string;
  n_features: number;
  live_compatible: boolean;
  job_id: number | null;
  created_at: string;
}

export interface ExcludedFeature {
  feature: string;
  reason: "constant" | "near_constant" | "duplicate" | "identifier";
  detail: string;
}

export interface ClassStat {
  rows: number;
  mean: number;
  median: number;
  pct_nonzero: number;
}

export interface FeatureStat {
  feature: string;
  by_class: Record<string, ClassStat>;
  best_single_threshold?: number; // URL only: balanced accuracy of the best one-feature rule
}

export interface FeatureSetReport {
  kind: FeatureTask;
  finished_at: string;
  rows: Record<string, number>;
  rows_by_class?: Record<string, Record<string, number>>;
  n_candidates: number;
  n_features: number;
  excluded: ExcludedFeature[];
  classes: string[];
  stats: FeatureStat[];
  checks: LeakageCheck[];
  warnings: string[];
  tld_top?: { tld: string; train_rows: number; risk: number }[];
  extra_test?: {
    dataset_id: number;
    name: string;
    steps: Record<string, number>;
    classes: string[];
    metric: string;
  } | null;
}

export interface FeatureSet extends FeatureSetSummary {
  feature_names: string[];
  config: Record<string, unknown> & {
    fitted_on?: string;
    scaling?: string;
    planned_models?: string[];
    descriptions?: Record<string, string>;
    tld_risk?: { prior: number; smoothing: number; folds: number; encoding: string };
    live_compatible?: string;
    near_constant_share?: number;
  };
  report: FeatureSetReport;
  paths: Record<string, string>;
}

// ----- Training Studio (Phase 4) -----------------------------------------------------------------
export type AlgorithmId = "logreg" | "random_forest" | "xgboost" | "isolation_forest";
export type ModelKind = "classifier" | "anomaly";
export type TrainTask = "network" | "phishing_url";

export interface Algorithm {
  id: AlgorithmId;
  label: string;
  description: string;
  scaled: boolean;
  params: Record<string, unknown>;
  kind: ModelKind;
  tasks: TrainTask[];
}

export interface TrainableFeatureSet {
  id: number;
  tag: string;
  task: TrainTask;
  dataset_id: number;
  dataset_name: string;
  version_tag: string;
  n_features: number;
  classes: string[];
  has_extra_test: boolean;
  ablation_available: boolean;
}

export interface TrainingOptions {
  algorithms: Algorithm[];
  feature_sets: TrainableFeatureSet[];
  defaults: {
    benign_cap: number;
    seed: number;
    imbalance: "class_weights" | "none";
    validation_fraction: number;
    anomaly_percentile: number;
  };
}

export interface ExperimentIn {
  feature_set_id: number;
  algorithms: AlgorithmId[];
  imbalance: "class_weights" | "none";
  benign_cap: number | null;
  seed: number;
  ablation: boolean;
  anomaly_percentile: number;
  name?: string;
}

export interface ExperimentStarted {
  experiment_id: number;
  job_id: number;
}

export interface RunSummary {
  id: number;
  experiment_id: number;
  algorithm: AlgorithmId;
  algorithm_label: string;
  kind: ModelKind;
  variant: string; // "all" | "without_subdomain_count"
  n_features: number;
  status: JobStatus;
  progress: number;
  macro_f1: number | null;
  threshold: number | null;
  error: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface PerClassMetric {
  class: string;
  precision: number;
  recall: number;
  f1: number;
  support: number;
  pr_auc: number | null;
  roc_auc: number | null;
}

export type CurvePoint = [number, number];

export interface SplitMetrics {
  per_class: PerClassMetric[];
  macro_f1: number;
  weighted_f1: number;
  accuracy: number;
  pr_auc: number | null;
  roc_auc: number | null;
  confusion: { labels: string[]; counts: number[][]; normalised: number[][] };
  rows: number;
  curves?: Record<string, { roc: CurvePoint[]; pr: CurvePoint[] } | null>;
}

export interface DetectionRow {
  class: string;
  rows: number;
  flagged: number;
  rate: number | null;
}

export interface RunMetrics {
  test?: SplitMetrics;
  validation?: SplitMetrics;
  fit_macro_f1?: number | null;
  threshold_validation_f1?: number | null;
  threshold_rule?: string;
  detection_by_class?: DetectionRow[];
  extra_test?: { name: string | null; rows: number; caught: number; recall: number; note: string } | null;
  feature_importance?: { feature: string; importance: number }[];
  train_seconds?: number;
  inference_ms_per_1000?: number;
  model_size_bytes?: number;
}

export interface Run extends RunSummary {
  task: TrainTask;
  experiment_name: string;
  feature_set_id: number;
  classes: string[];
  feature_names: string[];
  params: Record<string, unknown>;
  metrics: RunMetrics;
  durations: Record<string, number>;
  artifacts_path: string | null;
  job_id: number | null;
  settings: ExperimentSettings;
}

export interface ExperimentSettings {
  algorithms: AlgorithmId[];
  imbalance: "class_weights" | "none";
  seed: number;
  benign_cap: number | null;
  ablation: boolean;
  validation_fraction: number;
  anomaly_percentile?: number | null;
}

export interface ExperimentSummary {
  id: number;
  name: string;
  task: TrainTask;
  feature_set_id: number;
  feature_set_tag: string;
  dataset_name: string;
  settings: ExperimentSettings;
  job_id: number | null;
  job_status: JobStatus | null;
  created_at: string;
  runs: RunSummary[];
}

export interface Experiment extends ExperimentSummary {
  report: {
    validation?: string;
    cap?: Record<string, unknown>;
    tld_risk?: string;
    rows?: Record<string, Record<string, number>>;
    checks?: LeakageCheck[];
  };
  ablation: {
    algorithm: AlgorithmId;
    algorithm_label: string;
    with_feature: number | null;
    without_feature: number | null;
    drop: number | null;
  }[];
}

// ----- Model Registry (Phase 5) -----
export type Slot = "network_supervised" | "network_anomaly" | "phishing_url";

export interface EligibleRun {
  run_id: number;
  experiment_id: number;
  experiment_name: string;
  task: string;
  algorithm: string;
  algorithm_label: string;
  variant: string;
  slot: Slot;
  test_macro_f1: number | null;
  size_bytes: number | null;
  finished_at: string | null;
}

export interface ModelMetricsSummary {
  test_macro_f1?: number | null;
  validation_macro_f1?: number | null;
  test_macro_f1_without_free_hosting?: { groups_removed: string[]; rows_removed: number; macro_f1: number } | null;
  lowest_precision?: { class: string; precision: number; recall: number } | null;
}

export interface ModelRecord {
  id: number;
  name: string;
  task: string;
  slot: Slot;
  run_id: number | null;
  algorithm: string | null;
  algorithm_label: string | null;
  variant: string | null;
  feature_set_id: number | null;
  n_features: number;
  test_macro_f1: number | null;
  validation_macro_f1: number | null;
  threshold: number | null;
  threshold_phase4: number | null;
  threshold_source: string | null;
  size_bytes: number;
  is_active: boolean;
  activated_at: string | null;
  created_at: string;
  metrics_summary: ModelMetricsSummary;
}

export interface ModelDetail extends ModelRecord {
  feature_names: string[];
  classes: string[];
  card: string;
}

export interface ThresholdPoint {
  threshold: number;
  precision: number;
  recall: number;
  fpr: number;
  f1: number;
}

export interface ThresholdCurve {
  model_id: number;
  split: string;
  rows: number;
  positives: number;
  negatives: number;
  phase4_threshold: number;
  current_threshold: number | null;
  points: ThresholdPoint[];
}

// ----- Phishing Scanner (Phase 6) -------------------------------------------------------------

export type Verdict = "Safe" | "Suspicious" | "Phishing";
export type IntelStatus = "listed" | "not_listed" | "unavailable" | "not_configured";

export interface ScanReason {
  feature: string;
  value: number;
  contribution: number; // log-odds; > 0 pushes towards phishing
  direction: "phishing" | "legitimate";
  strength: "strong" | "moderate" | "slight";
  sentence: string;
}

export interface IntelResult {
  provider: string;
  name: string;
  status: IntelStatus;
  detail: string;
  matched_url?: string | null;
  feed_collected_at?: string | null;
  feed_size?: number;
}

export interface ScanResult {
  id: number;
  kind: "url" | "dns"; // "dns" = found by live DNS watch (live-dns branch), not typed
  url: string;
  hostname: string; // what the model actually scored
  probability: number;
  verdict: Verdict; // the model alone
  final_verdict: string; // after OpenPhish and the well-known-domain allowlist (6b)
  final_basis: "model" | "intel" | "allowlist" | "org"; // org = organisation trusted list (live-dns)
  reputation: Reputation | null;
  threshold: number;
  safe_cutoff: number;
  reasons: ScanReason[];
  explanation_note: string | null;
  notes: string[];
  intel: Record<string, IntelResult>;
  disagreement: string | null;
  model_id: number | null;
  model_name: string;
  latency_ms: number;
  host_ip: string | null;
  event_time: string; // naive: the event's own clock, shown exactly as stored
  alert_id: number | null;
  alert_hits: number | null; // clicks counted on that alert (repeat clicks within 1 h)
  created_at: string;
}

export interface Reputation {
  trusted: boolean;
  status: "well_known" | "org_trusted" | "platform" | "unknown" | "ip" | "unavailable";
  detail: string;
  registered_domain: string;
  tranco_rank: number | null;
  tranco_downloaded_at: string | null;
  top_n: number;
}

export interface ScanUrlInput {
  url: string;
  host_ip?: string | null;
  event_time?: string | null;
}

// ----- Network Analyzer (Phase 7) -----

export type AnalysisSource = "upload" | "test_split" | "scenario";
export type AnalysisStatus = "queued" | "running" | "done" | "failed";

export interface NetworkAnalysisSummary {
  id: number;
  source: AnalysisSource;
  source_name: string;
  status: AnalysisStatus;
  job_id: number | null;
  model_id: number | null;
  model_name: string;
  create_alerts: boolean;
  rows_total: number;
  rows_scored: number;
  rows_not_scored: number;
  rows_flagged: number;
  error: string | null;
  created_at: string;
}

export interface AnalysisMetrics extends Partial<SplitMetrics> {
  macro_f1: number;
  evaluated_rows: number;
  out_of_scope_labels: Record<string, number>;
  not_scored_labelled: number;
  classes_present?: string[];
  note?: string;
}

export interface RuleSource {
  src: string;
  windows: number;
  peak: number;
  peak_window: string;
  flows: number;
  flows_by_label: Record<string, number>;
}

export interface RuleResult {
  threshold: number;
  measure: "ports" | "flows";
  windows: number;
  sources: RuleSource[];
  source_count: number;
  flows: number;
  flows_by_label: Record<string, number>;
}

export interface RuleSummary {
  window_seconds: number;
  port_scan: RuleResult;
  brute_force: RuleResult;
  notes: string[];
}

export interface TimelinePoint {
  t: string;
  rule_hits: number;
  [cls: string]: number | string;
}

export interface TopSource {
  src: string;
  flagged: number;
  flows: number;
  classes: Record<string, number>;
  rule_hits: number;
}

export interface AnalysisAlerts {
  enabled: boolean;
  episodes: {
    total: number;
    by_type: Record<string, number>;
    brute_force_folded_into_scans: number;
    ml_min_flows: number;
    ml_below_minimum: number;
    ml_below_minimum_flows: number;
    ml_below_minimum_by_type: Record<string, number>;
  };
  // Labelled files only: per TRUE attack class, flows in an alert / below the minimum / missed by the model.
  attack_coverage: Record<string, { flows: number; in_alert: number; below_minimum: number; model_missed: number }> | null;
  home_net: string[];
  created: number[];
  extended: number[];
}

export interface NetworkAnalysis extends NetworkAnalysisSummary {
  metrics: AnalysisMetrics | null;
  rule_summary: RuleSummary | Record<string, never>;
  summary: {
    class_counts?: Record<string, number>;
    has_labels?: boolean;
    label_counts?: Record<string, number>;
    time_range?: [string, string];
    timeline?: { bucket: "minute" | "hour"; points: TimelinePoint[] };
    top_sources?: TopSource[];
    alerts?: AnalysisAlerts;
  };
}

export interface FlowRow {
  row: number;
  time: string;
  src: string;
  sport: number;
  dst: string;
  dport: number;
  proto: number;
  duration: number | null;
  pred: string | null;
  conf: number | null;
  rule_hits: string;
  orig_label: string | null;
  flagged: boolean;
}

export interface FlowPage {
  total: number;
  page: number;
  size: number;
  rows: FlowRow[];
}

export interface ScenarioReport {
  name: string;
  source: string;
  victim: string;
  window: [string, string];
  rows: number;
  by_split: Record<string, number>;
  by_label: Record<string, number>;
  by_split_label: { split: string; label: string; rows: number }[];
  victim_as_source: number;
  victim_as_destination: number;
  port_scan_windows: number;
  peak_ports_per_minute: number;
  peak_minute: string | null;
  train_share: number;
  note: string;
}

// ----- Phase 8: alerts, incidents, dashboard ---------------------------------------------------
export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "new" | "acknowledged" | "resolved" | "false_positive";
export type IncidentStatus = "open" | "investigating" | "resolved" | "false_positive";
export type AlertSource = "phishing" | "ids-ml" | "ids-anomaly" | "ids-rule";

/** Evidence differs per detector, so every field is optional (see backend scanner / network_alerts). */
export interface AlertEvidence {
  // phishing
  trigger?: "model" | "intel" | "model+intel";
  url?: string;
  hostname?: string;
  verdict?: string;
  final_verdict?: string;
  threshold?: number;
  model_name?: string;
  openphish?: IntelResult;
  scan_ids?: number[];
  // network
  host_role?: "originator" | "target";
  flow_count?: number;
  top_dst_ports?: { port: number; count: number }[];
  dst_ips?: Record<string, number>;
  mean_confidence?: number | null;
  rule?: { windows: number; peak: number; peak_window: string; threshold: number } | null;
  during_scan?: { note: string; flows: number; windows: number; peak_flows_per_minute: number }[];
  confirmed_by_ml?: boolean;
  analysis_ids?: number[];
  model_id?: number | null;
}

export interface Alert {
  id: number;
  source: AlertSource;
  alert_type: string;
  severity: Severity;
  score: number;
  title: string;
  explanation: string[];
  host_ip: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  event_time: string; // naive: the event's own clock
  evidence: AlertEvidence;
  scan_id: number | null;
  model_id: number | null;
  status: AlertStatus;
  hit_count: number;
  first_seen: string | null; // naive
  last_seen: string | null; // naive
  created_at: string; // UTC
  incident_ids: number[];
}

export interface AlertPage {
  total: number;
  page: number;
  size: number;
  items: Alert[];
}

export interface AlertFilters {
  severity?: Severity;
  source?: AlertSource;
  alert_type?: string;
  status?: AlertStatus;
  host_ip?: string;
  start?: string; // naive, data clock
  end?: string;
  page?: number;
  size?: number;
}

export interface IncidentBrief {
  id: number;
  rule: string;
  incident_type: string;
  title: string;
  host_ip: string | null;
  severity: Severity;
  combined_score: number;
  status: IncidentStatus;
  first_seen: string | null; // naive
  last_seen: string | null; // naive
  created_at: string;
  updated_at: string;
  alert_count: number;
}

export interface AlertDetail extends Alert {
  incidents: IncidentBrief[];
}

export interface ScorePart {
  alert_id: number;
  alert_type: string;
  source: AlertSource;
  raw: number;
  used: number;
  note: string | null;
}

export interface IncidentNote {
  at: string; // UTC ISO
  text: string;
  auto: boolean;
}

export interface IncidentDetail extends IncidentBrief {
  score_parts: ScorePart[];
  notes: IncidentNote[];
  alerts: (Alert & { role: "phishing" | "network" })[];
  window_minutes: number;
  rule_only_cap: number;
}

export interface IncidentPage {
  total: number;
  page: number;
  size: number;
  items: IncidentBrief[];
}

export interface RebuildResult {
  alerts_processed: number;
  incidents: number;
  created: number;
  removed: number;
}

export interface DashboardSummary {
  open_incidents: number;
  data_now: string | null; // naive: the latest alert time on the data clock
  alerts_last_24h: number;
  alerts_total: number;
  phishing_scans: number;
  alerts_by_type: { source: AlertSource; alert_type: string; count: number }[];
  latest_incidents: IncidentBrief[];
  models: { slot: string; model_id: number | null; name: string | null; test_macro_f1: number | null }[];
}

// ----- Live mode, rules only (live-lite branch) -----
export interface LiveInterface {
  id: string; // what the backend opens, e.g. \Device\NPF_Loopback
  name: string;
  description: string;
  ips: string[];
  loopback: boolean;
}

export interface LiveInterfaces {
  interfaces: LiveInterface[];
  local_ips: string[];
  suggested_home_net: string[];
  home_net: string[];
  default_dns_iface: string | null; // the interface with the default route (Wi-Fi)
}

export interface LiveCheckResult {
  syn_packets: number;
  windows_fired: number;
  created: number[];
  extended: number[];
}

export interface LiveStatus {
  running: boolean;
  iface: string | null;
  home_net: string[];
  started_at: string | null;
  syn_packets_total: number;
  syn_packets_last_minute: number;
  buffered: number;
  dropped: number;
  last_check: string | null;
  last_result: LiveCheckResult | null;
  error: string | null;
  check_every_s: number;
  dns: LiveDnsStatus;
}

/** Simple (everyday pages) or Expert (every page). Stored by the backend. */
export type UiMode = "simple" | "expert";

/** The adapter protection listens on, the automatic choice, and the adapters to pick from. */
export interface ProtectionAdapter {
  saved: string | null;
  automatic: string | null;
  options: { id: string; name: string; ips: string[]; loopback: boolean }[];
}

/** One-click protection (Home screen). `live` is the underlying capture status. */
export interface ProtectionStatus {
  protecting: boolean;
  adapter_name: string | null;
  adapter_ip: string | null;
  dns_error: string | null;
  open_incidents: number;
  live: LiveStatus;
}

/** A blocked website or email address (Blocked page). */
export interface BlockedItem {
  id: number;
  kind: "site" | "email";
  value: string;
  reason: string;
  added_from: string;
  enforced: boolean; // site written into the hosts file
  attempts: number;
  last_attempt_at: string | null;
  created_at: string;
}

export interface BlocklistStatus {
  hosts_file: string;
  listener: { enabled: boolean; ports_open: number[]; errors: Record<string, string>; attempts_seen: number };
  /** false: blocking and UNBLOCKING cannot reach Windows or the browser. */
  admin: boolean;
  /** Sites the browser still blocks although Threatifier no longer does. Must be empty. */
  stuck_in_browser: string[];
}

export interface LiveDnsFlag {
  hostname: string;
  score: number;
  verdict: string;
  at: string;
  alert_id?: number | null; // flagged (alerted) rows only
  scan_id?: number;
  openphish_listed?: boolean; // needs-review rows only
  domain?: string | null;
}

export interface LiveDnsStatus {
  running: boolean;
  iface: string | null;
  host_ip: string | null;
  counts: { queries: number; names: number; skipped: number; trusted: number; scanned: number; flagged: number; review: number; dropped: number };
  pending: number;
  last_flagged: LiveDnsFlag[];
  needs_review: LiveDnsFlag[];
  error: string | null;
}
