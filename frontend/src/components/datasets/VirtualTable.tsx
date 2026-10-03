import { useState } from "react";

import type { Cell } from "../../api/types";
import { formatCell } from "../../lib/format";

const ROW_HEIGHT = 32; // px; every row has the same height, so position = index * ROW_HEIGHT
const VIEW_HEIGHT = 480;
const OVERSCAN = 8; // extra rows above/below the visible area so fast scrolling looks smooth
const COL_WIDTH = 170;

interface Props {
  columns: string[];
  rows: Cell[][];
  firstRowNumber: number; // row number shown for rows[0] (the page offset)
}

/**
 * A "virtualised" table: only the ~25 rows inside the visible area exist in the page, the
 * rest are empty space. 500 rows x 86 columns would otherwise be 43,000 cells and make the
 * browser sluggish.
 */
export function VirtualTable({ columns, rows, firstRowNumber }: Props) {
  const [scrollTop, setScrollTop] = useState(0);
  const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const end = Math.min(rows.length, Math.ceil((scrollTop + VIEW_HEIGHT) / ROW_HEIGHT) + OVERSCAN);
  const width = 70 + columns.length * COL_WIDTH;

  return (
    <div
      className="overflow-auto rounded-lg border border-slate-200 text-xs dark:border-slate-800"
      style={{ height: VIEW_HEIGHT }}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div style={{ width }}>
        <div className="sticky top-0 z-10 flex bg-slate-100 font-semibold dark:bg-slate-800" style={{ height: ROW_HEIGHT }}>
          <div className="shrink-0 px-2 py-2 text-slate-500" style={{ width: 70 }}>#</div>
          {columns.map((c) => (
            <div key={c} title={c} className="shrink-0 truncate px-2 py-2" style={{ width: COL_WIDTH }}>
              {c}
            </div>
          ))}
        </div>
        <div style={{ height: rows.length * ROW_HEIGHT, position: "relative" }}>
          {rows.slice(start, end).map((row, i) => {
            const index = start + i;
            return (
              <div
                key={index}
                className="absolute left-0 flex border-t border-slate-100 dark:border-slate-800"
                style={{ top: index * ROW_HEIGHT, height: ROW_HEIGHT, width }}
              >
                <div className="shrink-0 px-2 py-2 tabular-nums text-slate-400" style={{ width: 70 }}>
                  {(firstRowNumber + index + 1).toLocaleString()}
                </div>
                {row.map((cell, j) => (
                  <div
                    key={j}
                    title={cell === null ? "missing" : String(cell)}
                    className={`shrink-0 truncate px-2 py-2 ${cell === null ? "bg-amber-50 dark:bg-amber-950/30" : ""} ${
                      cell === "Infinity" || cell === "-Infinity" ? "text-red-600 dark:text-red-400" : ""
                    }`}
                    style={{ width: COL_WIDTH }}
                  >
                    {formatCell(cell)}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
