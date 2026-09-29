// The one place that talks to the backend. Every page uses these typed functions,
// so URLs, headers and error handling are written only once.

import type { Health, Job, JobSummary } from "./types";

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
      // Without a timeout a hung server would leave the GUI waiting forever.
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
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
  return (await response.json()) as T;
}

export const api = {
  health: () => request<Health>("/health", {}, 5000),

  listJobs: (limit = 20) => request<JobSummary[]>(`/jobs?limit=${limit}`),
  getJob: (id: number) => request<Job>(`/jobs/${id}`),
  startDemoJob: (seconds = 20) =>
    request<Job>("/jobs/demo", { method: "POST", body: JSON.stringify({ seconds }) }),
  cancelJob: (id: number) => request<Job>(`/jobs/${id}/cancel`, { method: "POST" }),
};
