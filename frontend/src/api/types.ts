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
