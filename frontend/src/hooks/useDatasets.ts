import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import { DATASET_BUSY, type DatasetPatch } from "../api/types";

/** All datasets. Polls every 2 s while any dataset is being processed, otherwise every 30 s. */
export function useDatasets() {
  return useQuery({
    queryKey: ["datasets"],
    queryFn: api.listDatasets,
    refetchInterval: (query) =>
      query.state.data?.some((d) => DATASET_BUSY.includes(d.status)) ? 2000 : 30_000,
  });
}

export function useDataset(id: number | null) {
  return useQuery({
    queryKey: ["dataset", id],
    queryFn: () => api.getDataset(id!),
    enabled: id !== null,
    refetchInterval: (query) => {
      const ds = query.state.data;
      return ds && DATASET_BUSY.includes(ds.status) ? 1500 : false;
    },
  });
}

/** The profile exists only once the dataset is ready; `version` makes a re-profile refetch it. */
export function useProfile(id: number, enabled: boolean, version: string) {
  return useQuery({
    queryKey: ["profile", id, version],
    queryFn: () => api.getProfile(id),
    enabled,
    staleTime: Infinity, // a profile never changes; a new one gets a new query key
  });
}

export function usePreview(id: number, offset: number, limit: number, enabled: boolean) {
  return useQuery({
    queryKey: ["preview", id, offset, limit],
    queryFn: () => api.getPreview(id, offset, limit),
    enabled,
    placeholderData: keepPreviousData, // keep showing the old page while the next one loads
    staleTime: Infinity,
  });
}

export function usePresets() {
  return useQuery({ queryKey: ["presets"], queryFn: api.listPresets, staleTime: Infinity });
}

export function useSources() {
  return useQuery({ queryKey: ["sources"], queryFn: api.listSources });
}

/** After any change, refresh the dataset list and that dataset's detail. */
function useInvalidateDatasets() {
  const queryClient = useQueryClient();
  return (id?: number) => {
    void queryClient.invalidateQueries({ queryKey: ["datasets"] });
    if (id !== undefined) void queryClient.invalidateQueries({ queryKey: ["dataset", id] });
  };
}

export function useUpdateDataset(id: number) {
  const invalidate = useInvalidateDatasets();
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (patch: DatasetPatch) => api.updateDataset(id, patch),
    onSuccess: (ds) => {
      queryClient.setQueryData(["dataset", id], ds);
      invalidate(id);
    },
  });
}

export function useDeleteDataset() {
  const invalidate = useInvalidateDatasets();
  return useMutation({ mutationFn: (id: number) => api.deleteDataset(id), onSuccess: () => invalidate() });
}

export function useReprofile(id: number) {
  const invalidate = useInvalidateDatasets();
  return useMutation({ mutationFn: () => api.reprofile(id), onSuccess: () => invalidate(id) });
}

export function useRegisterPath() {
  const invalidate = useInvalidateDatasets();
  return useMutation({
    mutationFn: ({ path, name }: { path: string; name?: string }) => api.registerPath(path, name),
    onSuccess: () => invalidate(),
  });
}

export function useImportSource() {
  const invalidate = useInvalidateDatasets();
  return useMutation({
    mutationFn: ({ source, limit }: { source: string; limit?: number }) => api.importSource(source, limit),
    onSuccess: () => invalidate(),
  });
}

export function useBuildPhishing() {
  const invalidate = useInvalidateDatasets();
  return useMutation({ mutationFn: api.buildPhishingUrls, onSuccess: () => invalidate() });
}
