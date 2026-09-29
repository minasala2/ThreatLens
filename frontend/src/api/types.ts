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

export const ACTIVE_STATUSES: JobStatus[] = ["queued", "running"];

export function isActive(status: JobStatus): boolean {
  return ACTIVE_STATUSES.includes(status);
}
