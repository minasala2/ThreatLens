import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { ExperimentIn } from "../api/types";
import { isActive } from "../api/types";

/** Algorithms, trainable feature sets and default settings for the wizard. */
export function useTrainingOptions() {
  return useQuery({ queryKey: ["training-options"], queryFn: api.trainingOptions });
}

/** Every experiment, newest first. Polls every 2 s while one is still training. */
export function useExperiments() {
  return useQuery({
    queryKey: ["experiments"],
    queryFn: api.listExperiments,
    refetchInterval: (query) =>
      query.state.data?.some((e) => e.job_status && isActive(e.job_status)) ? 2000 : false,
  });
}

/** One experiment with its runs. Polls every second until its job has finished. */
export function useExperiment(id: number) {
  return useQuery({
    queryKey: ["experiment", id],
    queryFn: () => api.getExperiment(id),
    refetchInterval: (query) => {
      const status = query.state.data?.job_status;
      return !status || isActive(status) ? 1000 : false;
    },
  });
}

/** One run with all metrics. A finished run never changes, so it is then cached for good. */
export function useRun(id: number) {
  return useQuery({
    queryKey: ["run", id],
    queryFn: () => api.getRun(id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return !status || isActive(status) ? 1500 : false;
    },
  });
}

export function useCompareRuns(ids: number[]) {
  return useQuery({
    queryKey: ["compare", ids],
    queryFn: () => api.compareRuns(ids),
    enabled: ids.length >= 2,
    retry: false, // a 400 ("choose 2-4 runs") will not fix itself
  });
}

export function useStartExperiment() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: ExperimentIn) => api.startExperiment(body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["experiments"] }),
  });
}
