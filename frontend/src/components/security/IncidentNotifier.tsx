import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";

import { useDashboard } from "../../hooks/useSecurity";
import { announceIncident } from "../../lib/notify";

/**
 * Mounted once in the Layout, so it works on every page. It reuses the Dashboard query (polled
 * every 5 s) and announces every incident it has not seen before. The first answer only fills the
 * "seen" set: opening the app must not announce old incidents.
 *
 * Key = id + created_at, not the id alone: after "Reset demo data" SQLite hands out id 1 again,
 * and a "highest id seen" check would then miss the demo's incident.
 */
export function IncidentNotifier() {
  const dashboard = useDashboard();
  const navigate = useNavigate();
  const seen = useRef<Set<string> | null>(null);

  useEffect(() => {
    const incidents = dashboard.data?.latest_incidents;
    if (!incidents) return;
    const key = (i: { id: number; created_at: string }) => `${i.id}@${i.created_at}`;
    if (seen.current === null) {
      seen.current = new Set(incidents.map(key));
      return;
    }
    for (const i of [...incidents].sort((a, b) => a.id - b.id)) {
      if (seen.current.has(key(i))) continue;
      seen.current.add(key(i));
      announceIncident(i.id, i.host_ip, i.title, i.severity, () => navigate(`/incidents/${i.id}`));
    }
  }, [dashboard.data, navigate]);

  return null;
}
