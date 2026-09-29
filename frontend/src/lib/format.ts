/** "28 Sep 2026, 21:30:05" in the user's local time zone. */
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  return new Date(iso).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Seconds between two timestamps as "12.3 s" (or until now if `end` is missing). */
export function formatDuration(start: string | null, end: string | null): string {
  if (!start) return "-";
  const ms = (end ? new Date(end).getTime() : Date.now()) - new Date(start).getTime();
  return `${(ms / 1000).toFixed(1)} s`;
}
