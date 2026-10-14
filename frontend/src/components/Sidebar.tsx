import { NavLink } from "react-router-dom";

import { NAV_ITEMS } from "../lib/nav";

/** Left navigation. On narrow screens only the logo mark and the icons are shown. */
export function Sidebar() {
  return (
    <aside className="circuit-bg flex w-16 shrink-0 flex-col border-r border-slate-800 bg-slate-900 md:w-60">
      <div className="flex h-14 items-center border-b border-slate-800 px-3 md:px-4">
        {/* Wide: the horizontal logo (light text for the dark panel). Narrow: the mark only. */}
        <img src="/brand/logo-horizontal-light.svg" alt="THREATIFIER" className="hidden h-8 w-auto md:block" />
        <img src="/brand/logo-mark.svg" alt="THREATIFIER" className="h-8 w-auto md:hidden" />
      </div>
      <nav aria-label="Main" className="flex-1 overflow-y-auto p-2">
        <ul className="space-y-1">
          {NAV_ITEMS.map(({ path, label, icon: Icon }) => (
            <li key={path}>
              <NavLink
                to={path}
                title={label}
                className={({ isActive }) =>
                  `relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors duration-200 ${
                    isActive
                      ? "bg-indigo-950 text-white before:absolute before:inset-y-1.5 before:left-0 before:w-1 before:rounded-full before:bg-brand-red"
                      : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                  }`
                }
              >
                <Icon className="h-5 w-5 shrink-0" aria-hidden />
                <span className="hidden flex-1 md:inline">{label}</span>
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
    </aside>
  );
}
