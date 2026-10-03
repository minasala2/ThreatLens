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
export type DatasetStatus = "queued" | "ingesting" | "profiling" | "ready" | "failed" | "cancelled";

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

export const DATASET_BUSY: DatasetStatus[] = ["queued", "ingesting", "profiling"];
