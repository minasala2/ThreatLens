import { Construction } from "lucide-react";
import { Link } from "react-router-dom";

import { PageHeader } from "../components/PageHeader";
import type { NavItem } from "../lib/nav";

/** Placeholder for pages that later phases will build. */
export function ComingSoonPage({ item }: { item: NavItem }) {
  return (
    <>
      <PageHeader title={item.label} description={item.description} />
      <div className="card flex flex-col items-center gap-3 py-12 text-center">
        <Construction className="h-10 w-10 text-amber-500" aria-hidden />
        <h2 className="text-lg font-semibold">Coming in Phase {item.phase}</h2>
        <p className="max-w-md text-sm text-slate-500 dark:text-slate-400">
          This page is not built yet. Meanwhile, the{" "}
          <Link to="/system" className="font-medium text-indigo-600 underline dark:text-indigo-400">
            System
          </Link>{" "}
          page shows that the backend and the background job system are working.
        </p>
      </div>
    </>
  );
}
