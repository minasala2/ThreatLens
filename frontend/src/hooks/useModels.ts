import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";

/** Every registered model, newest first. */
export function useModels() {
  return useQuery({ queryKey: ["models"], queryFn: api.listModels });
}

/** Finished runs that can still be registered. */
export function useEligibleRuns() {
  return useQuery({ queryKey: ["eligible-runs"], queryFn: api.eligibleRuns });
}

/** One model with its card text. */
export function useModel(id: number | null) {
  return useQuery({ queryKey: ["model", id], queryFn: () => api.getModel(id!), enabled: id !== null });
}

/** The validation precision/recall/FPR curve of a URL model (never test). */
export function useThresholdCurve(id: number | null) {
  return useQuery({ queryKey: ["threshold-curve", id], queryFn: () => api.thresholdCurve(id!), enabled: id !== null, retry: false });
}

/** Refresh everything on this page (after a registration job, activation or threshold save). */
export function useRefreshModels() {
  const queryClient = useQueryClient();
  return () => {
    for (const key of ["models", "eligible-runs", "model", "threshold-curve"]) {
      queryClient.invalidateQueries({ queryKey: [key] });
    }
  };
}

export function useRegisterRun() {
  return useMutation({ mutationFn: ({ runId, name }: { runId: number; name?: string }) => api.registerRun(runId, name) });
}

export function useActivateModel() {
  const refresh = useRefreshModels();
  return useMutation({ mutationFn: (id: number) => api.activateModel(id), onSuccess: refresh });
}

export function useSaveThreshold() {
  const refresh = useRefreshModels();
  return useMutation({
    mutationFn: ({ id, threshold }: { id: number; threshold: number }) => api.saveThreshold(id, threshold),
    onSuccess: refresh,
  });
}
