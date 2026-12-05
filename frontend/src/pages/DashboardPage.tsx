import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api } from "../api/client";
import { IncidentFeed } from "../components/soc/IncidentFeed";
import { KpiTiles } from "../components/soc/KpiTiles";
import { SocHeader } from "../components/soc/SocHeader";
import { ProtectionPanel } from "../components/protection/ProtectionPanel";
import { useDashboard } from "../hooks/useSecurity";

/**
 * Simple home screen: the status, the key numbers, the incidents, and one button to check a link.
 * The detailed charts and the live radar are still in Expert mode's Alerts and Network pages.
 */
export function DashboardPage() {
  const dashboard = useDashboard();
  const live = useQuery({
    queryKey: ["live-status"],
    queryFn: api.liveStatus,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 5000),
    retry: false,
  });
  const d = dashboard.data;

  return (
    <div className="soc-bg circuit-bg -mx-4 -my-6 min-h-full px-4 py-6 sm:-mx-8 sm:px-8">
      <SocHeader d={d} updatedAt={dashboard.dataUpdatedAt} isError={dashboard.isError} />

      <div className="mb-6">
        <ProtectionPanel />
      </div>

      {dashboard.isPending ? (
        <p className="text-sm text-slate-400">Loading...</p>
      ) : !d ? (
        <p className="text-sm text-red-300">{dashboard.error?.message}</p>
      ) : (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-bold uppercase tracking-[0.2em] text-slate-300">Latest incidents</h2>
            <Link
              to="/check"
              className="rounded-lg bg-brand-red px-4 py-2 text-sm font-semibold text-white transition-opacity hover:opacity-90"
            >
              Check a link
            </Link>
          </div>
          <KpiTiles d={d} live={live.data} />
          <IncidentFeed d={d} />
        </div>
      )}
    </div>
  );
}
