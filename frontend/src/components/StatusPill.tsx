import { CheckCircle2, Loader2, XCircle } from "lucide-react";
import type { ReactNode } from "react";

import { useHealth } from "../hooks/useHealth";

/** Green "Connected" / red "Backend offline". Icon + text, so colour is not the only signal. */
export function StatusPill() {
  const { isPending, isError, data } = useHealth();

  if (isPending) {
    return (
      <Pill className="bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Checking...
      </Pill>
    );
  }
  if (isError) {
    return (
      <Pill className="bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300" title="The backend did not answer. Run start.bat.">
        <XCircle className="h-4 w-4" aria-hidden /> Backend offline
      </Pill>
    );
  }
  const degraded = data.status !== "ok";
  return (
    <Pill
      className={
        degraded
          ? "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300"
          : "bg-green-100 text-green-700 dark:bg-green-950 dark:text-green-300"
      }
      title={`Backend v${data.version}, database: ${data.db}`}
    >
      <CheckCircle2 className="h-4 w-4" aria-hidden /> {degraded ? "Connected (database problem)" : "Connected"}
    </Pill>
  );
}

function Pill({ className, title, children }: { className: string; title?: string; children: ReactNode }) {
  return (
    <span
      role="status"
      aria-live="polite"
      title={title}
      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold ${className}`}
    >
      {children}
    </span>
  );
}
