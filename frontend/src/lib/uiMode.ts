import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../api/client";
import type { UiMode } from "../api/types";

/** The pages shown in Simple mode, in sidebar order. */
export const SIMPLE_PATHS = ["/dashboard", "/check", "/incidents", "/blocked", "/settings"];

/**
 * The UI mode, saved in the backend so it is the same on every visit. Simple is the default
 * until the backend answers.
 */
export function useUiMode(): [UiMode, (mode: UiMode) => void] {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["ui-mode"], queryFn: api.getUiMode, staleTime: Infinity });
  const save = useMutation({
    mutationFn: (mode: UiMode) => api.setUiMode(mode),
    onError: () => void client.invalidateQueries({ queryKey: ["ui-mode"] }), // back to what is saved
  });
  const mode: UiMode = query.data?.mode ?? "simple";
  const setMode = (next: UiMode) => {
    client.setQueryData(["ui-mode"], { mode: next }); // instant, then saved
    save.mutate(next);
  };
  return [mode, setMode];
}
