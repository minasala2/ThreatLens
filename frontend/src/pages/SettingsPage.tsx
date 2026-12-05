import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, ExternalLink, KeyRound, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import { api } from "../api/client";
import type { ApiKey } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { AdapterSection } from "../components/settings/AdapterSection";
import { formatDateTime } from "../lib/format";
import { toast } from "../lib/toast";

/** Phase 1 part of Settings: API keys. Users and other settings arrive in Phase 9. */
export function SettingsPage() {
  const keys = useQuery({ queryKey: ["api-keys"], queryFn: api.listApiKeys });
  return (
    <>
      <PageHeader
        title="Settings"
        description="API keys for free data sources."
        help="Keys are stored in the local database inside backend/data (never in the code, git or this web page). After saving, the page only shows whether a key is set, never the key itself."
      />
      <section className="card space-y-5">
        <h2 className="flex items-center gap-2 font-semibold">
          <KeyRound className="h-5 w-5" aria-hidden /> API keys
        </h2>
        {keys.isError && <p className="text-sm text-red-600">Could not load keys: {keys.error.message}</p>}
        {keys.data?.map((k) => <KeyRow key={k.name} item={k} />)}
      </section>
      <AdapterSection />
    </>
  );
}

function KeyRow({ item }: { item: ApiKey }) {
  const [value, setValue] = useState("");
  const queryClient = useQueryClient();
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
    void queryClient.invalidateQueries({ queryKey: ["sources"] }); // the import cards show key badges
  };
  const save = useMutation({
    mutationFn: () => api.saveApiKey(item.name, value),
    onSuccess: () => {
      setValue(""); // do not keep the secret in the page after saving
      toast.success(`${item.label} saved.`);
      refresh();
    },
  });
  const remove = useMutation({ mutationFn: () => api.deleteApiKey(item.name), onSuccess: refresh });

  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  return (
    <form onSubmit={submit} className="space-y-2 border-t border-slate-100 pt-4 first:border-0 first:pt-0 dark:border-slate-800">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">{item.label}</h3>
        {item.configured ? (
          <span className="inline-flex items-center gap-1 text-sm text-green-700 dark:text-green-400">
            <CheckCircle2 className="h-4 w-4" aria-hidden />
            {item.origin === "env" ? "Set in backend/.env" : `Saved ${formatDateTime(item.updated_at)}`}
          </span>
        ) : (
          <span className="text-sm text-slate-500">Not set</span>
        )}
      </div>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        {item.help}{" "}
        <a href={item.signup_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-indigo-600 underline dark:text-indigo-400">
          Get a key <ExternalLink className="h-3 w-3" aria-hidden />
        </a>
      </p>
      <div className="flex flex-wrap gap-2">
        <input
          type="password"
          autoComplete="off"
          className="input-field max-w-sm font-mono"
          placeholder={item.configured ? "Paste a new key to replace it" : "Paste the key"}
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <button type="submit" className="btn-primary" disabled={save.isPending || value.trim().length < 4}>
          Save
        </button>
        {item.configured && item.origin === "settings" && (
          <button type="button" className="btn-danger" onClick={() => remove.mutate()} disabled={remove.isPending}>
            <Trash2 className="h-4 w-4" aria-hidden /> Remove
          </button>
        )}
      </div>
    </form>
  );
}
