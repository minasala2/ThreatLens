import { useQuery } from "@tanstack/react-query";

import { api } from "../api/client";

export const HEALTH_POLL_MS = 10_000;

/**
 * Asks the backend "are you alive?" every 10 seconds.
 * The top-bar pill and the System page share this one query (same key = same cache),
 * so there is only one request every 10 s no matter how many components use it.
 */
export function useHealth() {
  return useQuery({
    queryKey: ["health"],
    queryFn: api.health,
    refetchInterval: HEALTH_POLL_MS,
    refetchIntervalInBackground: true, // keep checking even if the tab is hidden
    retry: false, // report "offline" at once instead of retrying silently
  });
}
