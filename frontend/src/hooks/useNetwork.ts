import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { AnalysisSource, NetworkAnalysisSummary } from "../api/types";

const busy = (a: Pick<NetworkAnalysisSummary, "status"> | undefined) => !!a && (a.status === "queued" || a.status === "running");

/** Past analyses, newest first. Polls every 2 s while one is still running. */
export function useAnalyses() {
  return useQuery({
    queryKey: ["analyses"],
    queryFn: api.listAnalyses,
    refetchInterval: (q) => (q.state.data?.some(busy) ? 2000 : false),
  });
}

/** One analysis with its summary, metrics and rule results. */
export function useAnalysis(id: number | null) {
  return useQuery({
    queryKey: ["analysis", id],
    queryFn: () => api.getAnalysis(id!),
    enabled: id !== null,
    refetchInterval: (q) => (busy(q.state.data) ? 2000 : false),
  });
}

export interface FlowQuery {
  flaggedOnly: boolean;
  pred: string;
  rule: boolean;
  page: number;
  size: number;
}

/** One page of per-flow results (the server never sends them all). */
export function useFlows(id: number | null, query: FlowQuery, ready: boolean) {
  return useQuery({
    queryKey: ["flows", id, query],
    queryFn: () => api.analysisFlows(id!, query),
    enabled: id !== null && ready,
    placeholderData: keepPreviousData, // keep the old page on screen while the next one loads
  });
}

export function useStartAnalysis() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: { source: AnalysisSource; upload_id?: string; create_alerts: boolean }) => api.startAnalysis(body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["analyses"] }),
  });
}

export function useScenarioReport() {
  return useQuery({ queryKey: ["scenario-report"], queryFn: api.scenarioReport });
}

export function useExportScenario() {
  return useMutation({ mutationFn: api.exportScenario });
}
