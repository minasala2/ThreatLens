import { X } from "lucide-react";
import { useEffect } from "react";
import { Link } from "react-router-dom";

import type { AlertStatus } from "../../api/types";
import { useAlert, useSetAlertStatus } from "../../hooks/useSecurity";
import { formatDateTime } from "../../lib/format";
import { toast } from "../../lib/toast";
import { AlertEvidence } from "./AlertEvidence";
import { SOURCE_LABEL, SeverityBadge, StatusBadge, eventSpan } from "./badges";

const ACTIONS: { status: AlertStatus; label: string }[] = [
  { status: "acknowledged", label: "Acknowledge" },
  { status: "resolved", label: "Resolve" },
  { status: "false_positive", label: "False positive (unlinks it from incidents)" },
  { status: "new", label: "Back to new" },
];

/** A panel on the right with everything one alert stores. Escape or X closes it. */
export function AlertDrawer({ alertId, onClose }: { alertId: number; onClose: () => void }) {
  const alert = useAlert(alertId);
  const setStatus = useSetAlertStatus();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const a = alert.data;
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-900/40" onClick={onClose}>
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={`Alert ${alertId}`}
        className="h-full w-full max-w-xl overflow-y-auto bg-white p-6 shadow-xl dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-start justify-between gap-4">
          <h2 className="text-lg font-semibold">Alert #{alertId}</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
            <X className="h-5 w-5" />
          </button>
        </div>
        {alert.isPending ? (
          <p className="text-sm text-slate-500">Loading...</p>
        ) : !a ? (
          <p className="text-sm text-red-600">{alert.error?.message}</p>
        ) : (
          <div className="space-y-5">
            <div>
              <p className="font-medium">{a.title}</p>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
                <SeverityBadge severity={a.severity} />
                <StatusBadge status={a.status} />
                <span className="text-xs text-slate-500">
                  {SOURCE_LABEL[a.source]} · {a.alert_type} · score {a.score.toFixed(3)}
                </span>
              </div>
              <p className="mt-2 font-mono text-xs text-slate-500">
                {eventSpan(a.first_seen ?? a.event_time, a.last_seen)} (data time) · host {a.host_ip ?? "-"} · stored{" "}
                {formatDateTime(a.created_at)}
              </p>
            </div>

            <section>
              <h3 className="mb-2 text-sm font-semibold uppercase text-slate-500">Status</h3>
              <div className="flex flex-wrap gap-2">
                {ACTIONS.map(({ status, label }) => (
                  <button
                    key={status}
                    type="button"
                    disabled={setStatus.isPending || a.status === status}
                    className="btn-secondary px-3 py-1 text-xs"
                    onClick={() =>
                      setStatus.mutate(
                        { id: a.id, status },
                        { onSuccess: () => toast.success(`Alert #${a.id}: ${label.toLowerCase()}.`), onError: (e) => toast.error(e.message) },
                      )
                    }
                  >
                    {label}
                  </button>
                ))}
              </div>
            </section>

            <section>
              <h3 className="mb-2 text-sm font-semibold uppercase text-slate-500">Why</h3>
              <ul className="list-disc space-y-1 pl-5 text-sm">
                {a.explanation.map((line, i) => (
                  <li key={i}>{line}</li>
                ))}
              </ul>
            </section>

            <section>
              <h3 className="mb-2 text-sm font-semibold uppercase text-slate-500">Evidence</h3>
              <AlertEvidence alert={a} />
            </section>

            <section>
              <h3 className="mb-2 text-sm font-semibold uppercase text-slate-500">Incidents</h3>
              {a.incidents.length === 0 ? (
                <p className="text-sm text-slate-500">Not part of any incident.</p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {a.incidents.map((i) => (
                    <li key={i.id} className="flex flex-wrap items-center gap-2">
                      <Link to={`/incidents/${i.id}`} className="text-blue-700 hover:underline dark:text-blue-400">
                        #{i.id} {i.title}
                      </Link>
                      <SeverityBadge severity={i.severity} />
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        )}
      </aside>
    </div>
  );
}
