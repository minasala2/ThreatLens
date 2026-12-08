import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { api } from "../../api/client";

/**
 * Red bar on EVERY page while a site is still blocked in Chrome/Edge although Threatifier no
 * longer blocks it (incident 2026-12-08: google.com stayed blocked after it was unblocked).
 * Hidden when everything matches.
 */
export function StuckBlockBanner() {
  const list = useQuery({ queryKey: ["blocklist"], queryFn: api.blocklist, refetchInterval: 15000 });
  const stuck = list.data?.status.stuck_in_browser ?? [];
  if (stuck.length === 0) return null;
  return (
    <div role="alert" className="bg-red-700 px-4 py-2 text-center text-sm font-medium text-white">
      Still blocked in your browser although you unblocked it: {stuck.join(", ")}.{" "}
      <Link to="/blocked" className="underline">
        Fix it on the Blocked page
      </Link>
    </div>
  );
}
