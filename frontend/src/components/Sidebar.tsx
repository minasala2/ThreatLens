import { ShieldHalf } from "lucide-react";
import { NavLink } from "react-router-dom";

import { CURRENT_PHASE, NAV_ITEMS } from "../lib/nav";

/** Left navigation. On narrow screens only the icons are shown. */
export function Sidebar() {
  return (
    <aside className="flex w-16 shrink-0 flex-col border-r border-slate-200 bg-white md:w-60 dark:border-slate-800 dark:bg-slate-900">
      <div className="flex h-14 items-center gap-2 border-b border-slate-200 px-4 dark:border-slate-800">
        <ShieldHalf className="h-6 w-6 shrink-0 text-indigo-600" aria-hidden />
        <span className="hidden text-lg font-semibold md:inline">ThreatLens</span>
      </div>
      <nav aria-label="Main" className="flex-1 overflow-y-auto p-2">
        <ul className="space-y-1">
          {NAV_ITEMS.map(({ path, label, icon: Icon, phase }) => (
            <li key={path}>
              <NavLink
                to={path}
                title={label}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                    isActive
                      ? "bg-indigo-50 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300"
                      : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                  }`
                }
              >
                <Icon className="h-5 w-5 shrink-0" aria-hidden />
                <span className="hidden flex-1 md:inline">{label}</span>
                {phase > CURRENT_PHASE && (
                  <span className="hidden rounded bg-slate-100 px-1.5 text-[10px] text-slate-500 md:inline dark:bg-slate-800 dark:text-slate-400">
                    P{phase}
                  </span>
                )}
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
    </aside>
  );
}
