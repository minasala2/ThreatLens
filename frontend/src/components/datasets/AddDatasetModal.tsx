import { useState } from "react";
import { Link } from "react-router-dom";

import type { Started } from "../../api/types";
import { useJob } from "../../hooks/useJobs";
import { Modal } from "../Modal";
import { Tabs } from "../Tabs";
import { BuildTab } from "./BuildTab";
import { ConfirmDatasetPanel } from "./ConfirmDatasetPanel";
import { ImportTab } from "./ImportTab";
import { JobProgress } from "./JobProgress";
import { LocalPathTab } from "./LocalPathTab";
import { UploadTab } from "./UploadTab";

type TabId = "upload" | "path" | "import" | "build";

const TABS: { id: TabId; label: string }[] = [
  { id: "upload", label: "Upload" },
  { id: "path", label: "Local path" },
  { id: "import", label: "Import from source" },
  { id: "build", label: "Build phishing URL dataset" },
];

export interface StartedItem extends Started {
  title: string;
}

/** "Add dataset": four ways in, then live progress and the confirmation panel for each one. */
export function AddDatasetModal({ onClose }: { onClose: () => void }) {
  const [tab, setTab] = useState<TabId>("upload");
  const [started, setStarted] = useState<StartedItem[]>([]);
  const onStarted = (item: StartedItem) => setStarted((prev) => [item, ...prev]);

  return (
    <Modal title="Add dataset" onClose={onClose} wide>
      <Tabs tabs={TABS} active={tab} onChange={setTab} />
      {tab === "upload" && <UploadTab onStarted={onStarted} />}
      {tab === "path" && <LocalPathTab onStarted={onStarted} />}
      {tab === "import" && <ImportTab onStarted={onStarted} />}
      {tab === "build" && <BuildTab onStarted={onStarted} />}

      {started.length > 0 && (
        <section className="mt-6 space-y-4 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="font-semibold">Started here</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            You can close this window: the work continues on the server and the Datasets table shows its status.
          </p>
          {started.map((item) => (
            <StartedRow key={item.job_id} item={item} />
          ))}
        </section>
      )}
    </Modal>
  );
}

function StartedRow({ item }: { item: StartedItem }) {
  const { data: job } = useJob(item.job_id);
  return (
    <div className="space-y-3 rounded-xl border border-slate-200 p-3 dark:border-slate-800">
      <JobProgress jobId={item.job_id} title={item.title} />
      {job?.status === "succeeded" && (
        <>
          <ConfirmDatasetPanel datasetId={item.dataset_id} />
          <Link to={`/datasets/${item.dataset_id}`} className="text-sm font-medium text-indigo-600 underline dark:text-indigo-400">
            Open the dataset (profile, preview, labels)
          </Link>
        </>
      )}
    </div>
  );
}
