import { FileUp, X } from "lucide-react";
import { useRef, useState, type DragEvent } from "react";

import type { JobStatus } from "../../api/types";
import { formatBytes } from "../../lib/format";
import { uploadFile } from "../../lib/upload";
import { ProgressBar } from "../ProgressBar";
import type { StartedItem } from "./AddDatasetModal";

const ACCEPTED = [".csv", ".parquet", ".zip", ".eml"];

interface Item {
  key: string;
  file: File;
  progress: number; // 0-1
  state: "waiting" | "uploading" | "done" | "error" | "cancelled";
  error?: string;
  controller: AbortController;
}

const BAR_STATUS: Record<Item["state"], JobStatus> = {
  waiting: "queued",
  uploading: "running",
  done: "succeeded",
  error: "failed",
  cancelled: "cancelled",
};

/** Drag-and-drop upload. Files go one after another, each with its own progress bar. */
export function UploadTab({ onStarted }: { onStarted: (item: StartedItem) => void }) {
  const [items, setItems] = useState<Item[]>([]);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const busy = useRef(false);
  const queue = useRef<Item[]>([]);

  const patch = (key: string, change: Partial<Item>) =>
    setItems((prev) => prev.map((it) => (it.key === key ? { ...it, ...change } : it)));

  async function runQueue() {
    if (busy.current) return;
    busy.current = true;
    while (queue.current.length) {
      const item = queue.current.shift()!;
      if (item.controller.signal.aborted) continue;
      patch(item.key, { state: "uploading" });
      try {
        const started = await uploadFile(item.file, (p) => patch(item.key, { progress: p }), item.controller.signal);
        patch(item.key, { state: "done", progress: 1 });
        onStarted({ ...started, title: `Ingesting ${item.file.name}` });
      } catch (error) {
        const cancelled = item.controller.signal.aborted;
        patch(item.key, {
          state: cancelled ? "cancelled" : "error",
          error: cancelled ? undefined : error instanceof Error ? error.message : String(error),
        });
      }
    }
    busy.current = false;
  }

  function addFiles(list: FileList | null) {
    if (!list) return;
    const added: Item[] = Array.from(list).map((file) => {
      const ok = ACCEPTED.some((ext) => file.name.toLowerCase().endsWith(ext));
      return {
        key: `${file.name}-${file.size}-${Math.random()}`,
        file,
        progress: 0,
        state: ok ? "waiting" : "error",
        error: ok ? undefined : "Only .csv, .parquet, .zip and .eml files are accepted.",
        controller: new AbortController(),
      };
    });
    setItems((prev) => [...prev, ...added]);
    queue.current.push(...added.filter((it) => it.state === "waiting"));
    void runQueue();
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    addFiles(e.dataTransfer.files);
  }

  return (
    <div className="space-y-4">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={`flex flex-col items-center gap-2 rounded-xl border-2 border-dashed p-8 text-center transition ${
          dragging ? "border-indigo-500 bg-indigo-50 dark:bg-indigo-950/40" : "border-slate-300 dark:border-slate-700"
        }`}
      >
        <FileUp className="h-8 w-8 text-slate-400" aria-hidden />
        <p className="text-sm">Drop .csv, .parquet, .zip or .eml files here</p>
        <button type="button" className="btn-secondary" onClick={() => inputRef.current?.click()}>
          Choose files
        </button>
        <input
          ref={inputRef}
          type="file"
          multiple
          accept={ACCEPTED.join(",")}
          className="hidden"
          onChange={(e) => {
            addFiles(e.target.files);
            e.target.value = ""; // allow choosing the same file again
          }}
        />
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Up to 5 GB per file, sent in 10 MB pieces. Each file becomes its own dataset; put several CSVs in one .zip
          (or use Local path) to combine them. For very large datasets, Local path avoids making a copy.
        </p>
      </div>

      {items.length > 0 && (
        <ul className="space-y-3">
          {items.map((it) => (
            <li key={it.key} className="space-y-1">
              <div className="flex items-center justify-between gap-2 text-sm">
                <span className="truncate font-medium">{it.file.name}</span>
                <span className="flex shrink-0 items-center gap-2 text-xs text-slate-500">
                  {formatBytes(it.file.size)} · {it.state === "uploading" ? `${Math.round(it.progress * 100)}%` : it.state}
                  {(it.state === "uploading" || it.state === "waiting") && (
                    <button type="button" aria-label={`Cancel ${it.file.name}`} onClick={() => it.controller.abort()}>
                      <X className="h-4 w-4" />
                    </button>
                  )}
                </span>
              </div>
              <ProgressBar value={it.progress * 100} status={BAR_STATUS[it.state]} label={`${it.file.name} upload`} size="sm" />
              {it.error && <p className="text-xs text-red-600 dark:text-red-400">{it.error}</p>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
