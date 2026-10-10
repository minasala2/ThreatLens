import { StatusPill } from "./StatusPill";

/** Thin bar above every page: product line on the left, backend status on the right. */
export function TopBar() {
  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-slate-800 bg-slate-900/80 px-4 backdrop-blur sm:px-8">
      <span className="text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">
        AI Cyber Threat Detection
      </span>
      <div className="flex items-center gap-3">
        <StatusPill />
      </div>
    </header>
  );
}
