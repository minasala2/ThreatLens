import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";

/** Cleaned versions a feature set can be built from. */
export function useFeatureSources() {
  return useQuery({ queryKey: ["feature-sources"], queryFn: api.listFeatureSources });
}

/** Every feature set, newest first. */
export function useFeatureSets() {
  return useQuery({ queryKey: ["feature-sets"], queryFn: api.listFeatureSets });
}

/** One feature set with its full report. Feature sets never change, so it is cached for good. */
export function useFeatureSet(id: number | null) {
  return useQuery({
    queryKey: ["feature-set", id],
    queryFn: () => api.getFeatureSet(id!),
    enabled: id !== null,
    staleTime: Infinity,
  });
}

/** Start a feature-set job. The page watches the job and refreshes the lists when it ends. */
export function useStartFeatureSet() {
  return useMutation({
    mutationFn: ({ versionId, extraTestDatasetId }: { versionId: number; extraTestDatasetId: number | null }) =>
      api.startFeatureSet(versionId, extraTestDatasetId),
  });
}

/** Refresh both lists (after a job finishes). */
export function useRefreshFeatures() {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({ queryKey: ["feature-sets"] });
    void queryClient.invalidateQueries({ queryKey: ["feature-sources"] });
  };
}
