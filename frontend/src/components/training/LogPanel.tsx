import { useEffect, useRef } from "react";

/** A scrolling log that follows new lines (unless the user has scrolled up to read). */
export function LogPanel({ text, height = "max-h-72" }: { text: string; height?: string }) {
  const ref = useRef<HTMLPreElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 80) el.scrollTop = el.scrollHeight;
  }, [text]);
  if (!text.trim()) return <p className="text-sm text-slate-500">No log lines yet.</p>;
  return (
    <pre
      ref={ref}
      className={`${height} overflow-auto whitespace-pre-wrap rounded-lg bg-slate-100 p-3 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300`}
    >
      {text}
    </pre>
  );
}
