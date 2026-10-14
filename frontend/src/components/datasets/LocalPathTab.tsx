import { FolderOpen } from "lucide-react";
import { useState, type FormEvent } from "react";

import { useRegisterPath } from "../../hooks/useDatasets";
import type { StartedItem } from "./AddDatasetModal";

/** Register a file or folder that is already on this computer (no upload, no CSV copy). */
export function LocalPathTab({ onStarted }: { onStarted: (item: StartedItem) => void }) {
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const register = useRegisterPath();

  function submit(e: FormEvent) {
    e.preventDefault();
    register.mutate(
      { path: path.trim(), name: name.trim() || undefined },
      {
        onSuccess: (started) => {
          onStarted({ ...started, title: `Ingesting ${path.trim()}` });
          setPath("");
          setName("");
        },
      },
    );
  }

  return (
    <form className="space-y-4" onSubmit={submit}>
      <label className="block text-sm">
        <span className="mb-1 block text-slate-600 dark:text-slate-300">File or folder path on this computer</span>
        <input
          className="input-field font-mono"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          placeholder="C:\Users\you\Documents\datasets\CIC-IDS2017\TrafficLabelling"
          required
        />
      </label>
      <label className="block text-sm">
        <span className="mb-1 block text-slate-600 dark:text-slate-300">Dataset name (optional)</span>
        <input className="input-field" value={name} onChange={(e) => setName(e.target.value)} placeholder="CIC-IDS2017 all days" />
      </label>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        A folder becomes one dataset made of all its .csv/.parquet files (they must have the same columns). Your original
        files are only read: never moved, changed or deleted. Threatifier stores one compressed parquet version of the data.
        Tip: in Windows Explorer, Shift + right-click a file or folder and choose "Copy as path".
      </p>
      <button type="submit" className="btn-primary" disabled={register.isPending || !path.trim()}>
        <FolderOpen className="h-4 w-4" aria-hidden /> {register.isPending ? "Checking..." : "Register and ingest"}
      </button>
    </form>
  );
}
