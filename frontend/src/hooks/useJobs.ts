import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import { isActive } from "../api/types";

/** Recent jobs. Polls every second while any job is active, otherwise every 10 s. */
export function useJobList(limit = 10) {
  return useQuery({
    queryKey: ["jobs", limit],
    queryFn: () => api.listJobs(limit),
    refetchInterval: (query) =>
      query.state.data?.some((job) => isActive(job.status)) ? 1000 : 10_000,
  });
}

/**
 * One job with its logs. Polls every second until the job finishes.
 * Because the state is read from the backend, a page refresh simply picks up where it was.
 */
export function useJob(id: number | null) {
  return useQuery({
    queryKey: ["job", id],
    queryFn: () => api.getJob(id!),
    enabled: id !== null,
    refetchInterval: (query) => {
      const job = query.state.data;
      return !job || isActive(job.status) ? 1000 : false;
    },
  });
}

export function useStartDemoJob() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.startDemoJob(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["jobs"] }),
  });
}

export function useCancelJob() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api.cancelJob(id),
    onSuccess: (job) => {
      queryClient.setQueryData(["job", job.id], job);
      queryClient.invalidateQueries({ queryKey: ["jobs"] });
    },
  });
}
