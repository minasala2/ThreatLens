// Chunked upload: send a big file as numbered pieces (10 MB by default, decided by the server).
// Why: a single 300 MB request is fragile and gives no progress; pieces are small, each one can
// be retried, and after every piece we know exactly how far we are.

import { ApiError, api } from "../api/client";
import type { Started } from "../api/types";

const RETRIES = 3;

export async function uploadFile(
  file: File,
  onProgress: (fraction: number) => void,
  signal: AbortSignal,
): Promise<Started> {
  // Dataset Hub: the finished upload becomes a new dataset.
  return uploadThen(file, onProgress, signal, (uploadId) => api.uploadComplete(uploadId));
}

/** Send all chunks, then hand the upload id to `finish` (e.g. the Network Analyzer starts an analysis). */
export async function uploadThen<T>(
  file: File,
  onProgress: (fraction: number) => void,
  signal: AbortSignal,
  finish: (uploadId: string) => Promise<T>,
): Promise<T> {
  const init = await api.uploadInit(file.name, file.size);
  try {
    for (let index = 0; index < init.total_chunks; index++) {
      const start = index * init.chunk_bytes;
      const chunk = file.slice(start, Math.min(start + init.chunk_bytes, file.size));
      await sendWithRetry(init.upload_id, index, chunk, signal);
      onProgress((index + 1) / init.total_chunks);
    }
    return await finish(init.upload_id);
  } catch (error) {
    // Tell the server to throw away the half-finished file (best effort).
    void api.uploadAbort(init.upload_id).catch(() => undefined);
    throw error;
  }
}

async function sendWithRetry(uploadId: string, index: number, chunk: Blob, signal: AbortSignal) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await api.uploadChunk(uploadId, index, chunk, signal);
    } catch (error) {
      // Re-sending a chunk is safe: the server writes it at its own position in the file.
      // A 4xx answer means the request itself is wrong; sending it again would not help.
      const clientError = error instanceof ApiError && error.status >= 400 && error.status < 500;
      if (signal.aborted || clientError || attempt >= RETRIES) throw error;
      await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
    }
  }
}
