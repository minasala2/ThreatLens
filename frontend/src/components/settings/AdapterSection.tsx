import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Network } from "lucide-react";
import { useEffect, useState } from "react";

import { api } from "../../api/client";
import { toast } from "../../lib/toast";

/**
 * Settings (Simple section): which network adapter protection watches. Automatic is the
 * default; this is the only place the adapter can be changed in Simple mode.
 */
export function AdapterSection() {
  const client = useQueryClient();
  const adapters = useQuery({ queryKey: ["protection-adapter"], queryFn: api.protectionAdapter, retry: false });
  const [choice, setChoice] = useState("");

  useEffect(() => {
    if (adapters.data) setChoice(adapters.data.saved ?? adapters.data.automatic ?? "");
  }, [adapters.data]);

  const onSaved = (data: unknown) => {
    void client.invalidateQueries({ queryKey: ["protection-adapter"] });
    void client.invalidateQueries({ queryKey: ["protection-status"] });
    toast.success("Adapter saved. Stop and start protection to use it.");
    return data;
  };
  const onError = (e: Error) => toast.error(e.message);
  const save = useMutation({ mutationFn: () => api.setProtectionAdapter(choice), onSuccess: onSaved, onError });
  const reset = useMutation({ mutationFn: api.resetProtectionAdapter, onSuccess: onSaved, onError });

  const data = adapters.data;
  const automaticName = data?.options.find((o) => o.id === data.automatic)?.name;

  return (
    <section className="card space-y-4">
      <h2 className="flex items-center gap-2 font-semibold">
        <Network className="h-5 w-5" aria-hidden /> Network adapter for protection
      </h2>
      {adapters.isPending && <p className="text-sm text-slate-400">Loading adapters...</p>}
      {adapters.isError && <p className="text-sm text-red-300">Could not load adapters: {adapters.error.message}</p>}
      {data && (
        <>
          <p className="text-sm text-slate-400">
            {data.saved ? "Using the adapter you picked." : `Automatic: ${automaticName ?? "no adapter found"}.`}
          </p>
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-sm">
              Adapter
              <select className="input-field w-full max-w-xl" value={choice} onChange={(e) => setChoice(e.target.value)}>
                {data.options.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name} {o.ips.length ? `(${o.ips.join(", ")})` : ""}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="btn-primary" disabled={!choice || save.isPending} onClick={() => save.mutate()}>
              Save adapter
            </button>
            <button type="button" className="btn-secondary" disabled={reset.isPending || !data.saved} onClick={() => reset.mutate()}>
              Reset to automatic
            </button>
          </div>
        </>
      )}
    </section>
  );
}
