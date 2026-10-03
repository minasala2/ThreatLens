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

/** 1536 -> "1.5 KB", 300_000_000 -> "286.1 MB". */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

/** 445909 -> "445,909" (or "-" when unknown). */
export function formatNumber(n: number | null | undefined): string {
  return n === null || n === undefined ? "-" : n.toLocaleString();
}

/** A table cell as text: null -> empty, long text cut so the table stays readable. */
export function formatCell(value: string | number | boolean | null, max = 60): string {
  if (value === null) return "";
  const text = typeof value === "number" && !Number.isInteger(value) ? String(Number(value.toPrecision(6))) : String(value);
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}
