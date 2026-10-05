import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";

/** Recipes that fit one dataset (the backend marks the one made for its preset). */
export function useRecipes(datasetId: number | null) {
  return useQuery({
    queryKey: ["recipes", datasetId],
    queryFn: () => api.listRecipes(datasetId!),
    enabled: datasetId !== null,
    staleTime: Infinity, // presets only change when the code changes
  });
}

/** Start a cleaning job; refresh the dataset so its "Cleaning" status and job appear at once. */
export function useRunCleaning() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ datasetId, recipeId }: { datasetId: number; recipeId: string }) =>
      api.runCleaning(datasetId, recipeId),
    onSuccess: (started) => {
      void queryClient.invalidateQueries({ queryKey: ["datasets"] });
      void queryClient.invalidateQueries({ queryKey: ["dataset", started.dataset_id] });
    },
  });
}
