import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { AlertFilters, AlertStatus, IncidentStatus } from "../api/types";

/**
 * Live updates by POLLING: every 5 s TanStack Query asks again. A WebSocket would push changes
 * instantly, but for one user watching a demo 5 s is fast enough, and polling needs no extra
 * server code or reconnect logic (hackathon decision). All Phase 8 queries share the "security"
 * key prefix, so one change (e.g. an alert acknowledged) refreshes every page at once.
 */
export const LIVE_POLL_MS = 5_000;

const live = { refetchInterval: LIVE_POLL_MS, retry: false } as const;

export function useAlerts(filters: AlertFilters) {
  return useQuery({ queryKey: ["security", "alerts", filters], queryFn: () => api.listAlerts(filters), ...live });
}

export function useAlert(id: number | null) {
  return useQuery({
    queryKey: ["security", "alert", id],
    queryFn: () => api.getAlert(id as number),
    enabled: id !== null,
    ...live,
  });
}

export function useIncidents(status?: IncidentStatus) {
  return useQuery({ queryKey: ["security", "incidents", status], queryFn: () => api.listIncidents(status), ...live });
}

export function useIncident(id: number) {
  return useQuery({ queryKey: ["security", "incident", id], queryFn: () => api.getIncident(id), ...live });
}

export function useDashboard() {
  return useQuery({ queryKey: ["security", "dashboard"], queryFn: api.dashboardSummary, ...live });
}

/** Any change here can alter lists, details and the dashboard: refresh them all. */
function useSecurityMutation<T, V>(fn: (vars: V) => Promise<T>) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["security"] }),
  });
}

export const useSetAlertStatus = () =>
  useSecurityMutation(({ id, status }: { id: number; status: AlertStatus }) => api.setAlertStatus(id, status));

export const useSetIncidentStatus = () =>
  useSecurityMutation(({ id, status }: { id: number; status: IncidentStatus }) => api.setIncidentStatus(id, status));

export const useAddIncidentNote = () =>
  useSecurityMutation(({ id, text }: { id: number; text: string }) => api.addIncidentNote(id, text));

export const useRebuildIncidents = () => useSecurityMutation((_: void) => api.rebuildIncidents());
