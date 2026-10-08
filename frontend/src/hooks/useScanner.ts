import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { ScanUrlInput } from "../api/types";

/** The latest 50 scans, newest first. */
export function useScanHistory() {
  return useQuery({ queryKey: ["scan-history"], queryFn: () => api.scanHistory(50) });
}

/** Scan one URL; refreshes the history table afterwards. */
export function useScanUrl() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: ScanUrlInput) => api.scanUrl(input),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scan-history"] }),
  });
}

/** Demo reset: deletes every scan and alert (never models or datasets). Needs "DELETE". */
export function useResetScans() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (confirm: string) => api.resetScans(confirm),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scan-history"] }),
  });
}
