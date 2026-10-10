// Chart colours (dataviz reference palette, validated for CVD and contrast in both themes).
// Categorical slots are assigned in this fixed order and follow the entity (a class or a run),
// never its rank. Light-mode slots 3-4 are below 3:1 contrast, so every chart also has a legend
// and a table with the exact numbers.

import { useEffect, useState } from "react";

// Brand palette (brand-ui): red, light grey, mid grey, soft red. Charts keep their legends and
// number tables, so colour is never the only way to read a series.
const CATEGORICAL = {
  light: ["#EF1D26", "#E5E5E5", "#8f8f8f", "#f5a9ad"],
  dark: ["#EF1D26", "#E5E5E5", "#8f8f8f", "#f5a9ad"],
};

// Sequential blue (near zero -> high). In dark mode "near zero" recedes into the dark surface.
const SEQUENTIAL = {
  light: ["#f1f5f9", "#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"],
  dark: ["#272727", "#3a1a1c", "#5a1d21", "#7a1418", "#a8191f", "#CD2026", "#EF1D26", "#ff8f95"],
};

/** Legend labels in normal text colour; the coloured swatch next to them carries the identity. */
export const legendText = (value: string) => <span className="text-slate-600 dark:text-slate-300">{value}</span>;

export const AXIS = { tick: { fontSize: 12, fill: "#A3A3A3" }, stroke: "#3d3d3d" };

/** True while the app is in dark mode (the `dark` class on <html>, see lib/theme.ts). */
export function useIsDark(): boolean {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  useEffect(() => {
    const observer = new MutationObserver(() => setDark(document.documentElement.classList.contains("dark")));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);
  return dark;
}

/** The colour of categorical slot i (0-3). */
export function seriesColor(i: number, dark: boolean): string {
  const slots = dark ? CATEGORICAL.dark : CATEGORICAL.light;
  return slots[i % slots.length];
}

/** Cell colour for a value in 0..1, plus a text colour that stays readable on it. */
export function heatColor(value: number, dark: boolean): { bg: string; fg: string } {
  const ramp = dark ? SEQUENTIAL.dark : SEQUENTIAL.light;
  const step = value <= 0 ? 0 : Math.min(ramp.length - 1, 1 + Math.floor(value * (ramp.length - 1)));
  const strong = step >= 4;
  const fg = dark ? (step >= ramp.length - 1 ? "#141414" : "#f0f0f0") : strong ? "#ffffff" : "#0f172a";
  return { bg: ramp[step], fg };
}

/** 0.861234 -> "0.861". */
export function fmt3(value: number | null | undefined): string {
  return value === null || value === undefined ? "-" : value.toFixed(3);
}

/** 0.0123 -> "1.2 %". */
export function fmtPct(value: number | null | undefined, digits = 1): string {
  return value === null || value === undefined ? "-" : `${(100 * value).toFixed(digits)} %`;
}

/** Download rows as a CSV file (values with commas or quotes are quoted). */
export function downloadCsv(filename: string, rows: (string | number | null)[][]): void {
  const cell = (v: string | number | null) => {
    const text = v === null ? "" : String(v);
    return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  const blob = new Blob([rows.map((r) => r.map(cell).join(",")).join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
