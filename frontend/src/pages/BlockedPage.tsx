import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Globe, Mail, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import { api } from "../api/client";
import type { BlockedItem } from "../api/types";
import { formatDateTime } from "../lib/format";
import { toast } from "../lib/toast";

/**
 * Blocked websites and email addresses. A person adds them (never the model alone).
 * Websites are really blocked on this computer through the hosts file; attempts raise an alert.
 */
export function BlockedPage() {
  const client = useQueryClient();
  const list = useQuery({ queryKey: ["blocklist"], queryFn: api.blocklist, refetchInterval: 5000 });
  const [kind, setKind] = useState<"site" | "email">("site");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");

  const refresh = () => {
    void client.invalidateQueries({ queryKey: ["blocklist"] });
    void client.invalidateQueries({ queryKey: ["security"] });
  };
  const add = useMutation({
    mutationFn: () => api.addBlocked(kind, value, reason),
    onSuccess: (r) => {
      setValue("");
      setReason("");
      refresh();
      if (r.warning) toast.error(r.warning);
      else toast.success(`${r.item.value} is blocked.`);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.removeBlocked(id),
    onSuccess: (r) => {
      refresh();
      if (r.warning) toast.error(r.warning);
      else toast.success("Unblocked.");
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const resync = useMutation({
    mutationFn: api.resyncBlocklist,
    onSuccess: (r) => {
      refresh();
      if (r.warning) toast.error(r.warning);
      else if (r.status.stuck_in_browser.length === 0) toast.success("Browser and hosts file match the list again.");
    },
    onError: (e: Error) => toast.error(e.message),
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (value.trim()) add.mutate();
  };

  const items = list.data?.items ?? [];
  const status = list.data?.status;
  const attempts = items.reduce((n, i) => n + i.attempts, 0);
  const notEnforced = items.filter((i) => i.kind === "site" && !i.enforced).length;

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <Ban className="h-6 w-6 text-brand-red" aria-hidden /> Blocked
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Websites on this list cannot be opened on this computer. Every attempt to open one, and every checked email
          that involves a blocked address, raises an alert.
        </p>
      </header>

      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Blocked websites" value={items.filter((i) => i.kind === "site").length} />
        <Stat label="Blocked email addresses" value={items.filter((i) => i.kind === "email").length} />
        <Stat label="Attempts stopped" value={attempts} />
      </div>

      {status && status.stuck_in_browser.length > 0 && (
        <div role="alert" className="card border-l-4 border-red-500 bg-red-950/40 text-sm text-red-100">
          <p className="font-semibold text-red-300">
            Still blocked in your browser: {status.stuck_in_browser.join(", ")}
          </p>
          <p className="mt-1">
            You unblocked {status.stuck_in_browser.length === 1 ? "this site" : "these sites"} here, but Chrome/Edge still
            block {status.stuck_in_browser.length === 1 ? "it" : "them"}.{" "}
            {status.admin
              ? "Click Fix now."
              : <>Threatifier is not running as administrator. Close it and start it with <b>start-live-admin.bat</b> (right-click, Run as administrator), or run <b>emergency-unblock.bat</b>.</>}
          </p>
          {status.admin && (
            <button className="btn-primary mt-2" onClick={() => resync.mutate()} disabled={resync.isPending}>
              Fix now
            </button>
          )}
        </div>
      )}

      {status && !status.admin && (
        <p role="alert" className="card border-l-4 border-red-500 text-sm text-red-200">
          <b>Not running as administrator.</b> Blocking AND unblocking cannot reach Windows or your browser right now, so
          what you change here will not take effect. Close the app and start it with <b>start-live-admin.bat</b>
          (right-click, Run as administrator).
        </p>
      )}

      {notEnforced > 0 && (
        <p className="card border-l-4 border-amber-400 text-sm text-amber-200">
          {notEnforced} website(s) are listed but not yet blocked on this computer: the app has no permission to change
          the hosts file. Close the app and start it with <b>start-live-admin.bat</b> (right-click, Run as administrator).
        </p>
      )}

      <form onSubmit={submit} className="card space-y-3">
        <h2 className="font-semibold">Block something</h2>
        <div className="flex flex-wrap gap-2">
          <KindButton active={kind === "site"} onClick={() => setKind("site")} icon={<Globe className="h-4 w-4" />}>Website</KindButton>
          <KindButton active={kind === "email"} onClick={() => setKind("email")} icon={<Mail className="h-4 w-4" />}>Email address</KindButton>
        </div>
        <div className="flex flex-wrap gap-3">
          <input
            className="input-field min-w-[16rem] flex-1"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={kind === "site" ? "evil-site.com or a full link" : "someone@evil-site.com"}
            aria-label={kind === "site" ? "Website to block" : "Email address to block"}
          />
          <input
            className="input-field min-w-[12rem] flex-1"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Why (optional)"
            aria-label="Reason"
          />
          <button type="submit" className="rounded-lg bg-brand-red px-5 py-2 font-semibold text-white disabled:opacity-40" disabled={!value.trim() || add.isPending}>
            {add.isPending ? "Blocking..." : "Block"}
          </button>
        </div>
      </form>

      <section className="card overflow-x-auto">
        {list.isPending ? (
          <p className="text-sm text-slate-400">Loading...</p>
        ) : list.isError ? (
          <p className="text-sm text-red-300">Could not load the blocklist: {list.error.message}</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400">Nothing is blocked yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="py-2 pr-3">Blocked</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Attempts</th>
                <th className="py-2 pr-3">Last attempt</th>
                <th className="py-2 pr-3">Added</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {items.map((item) => (
                <Row key={item.id} item={item} onRemove={() => remove.mutate(item.id)} busy={remove.isPending} />
              ))}
            </tbody>
          </table>
        )}
      </section>

      {status && (
        <p className="text-xs text-slate-500">
          Hosts file: {status.hosts_file}. Attempt catcher:{" "}
          {!status.listener.enabled
            ? "off"
            : status.listener.ports_open.length
              ? `listening on 127.0.0.1 port ${status.listener.ports_open.join(" and ")}`
              : "not running"}
          {Object.values(status.listener.errors).map((e) => ` (${e})`)}.
        </p>
      )}
    </div>
  );
}

function Row({ item, onRemove, busy }: { item: BlockedItem; onRemove: () => void; busy: boolean }) {
  const status = item.kind === "email" ? "Alerts on checked emails" : item.enforced ? "Blocked on this computer" : "Listed, not enforced";
  const colour = item.kind === "site" && !item.enforced ? "text-amber-300" : "text-emerald-300";
  return (
    <tr>
      <td className="py-2 pr-3">
        <span className="font-mono text-slate-100">{item.value}</span>
        {item.added_from === "auto" && (
          <span className="ml-2 rounded bg-red-950 px-1.5 py-0.5 text-xs font-semibold text-red-200">Auto-blocked</span>
        )}
        {item.reason && <span className="block text-xs text-slate-500">{item.reason}</span>}
      </td>
      <td className="py-2 pr-3">{item.kind === "site" ? "Website" : "Email"}</td>
      <td className={`py-2 pr-3 ${colour}`}>{status}</td>
      <td className="py-2 pr-3 font-mono">{item.attempts}</td>
      <td className="py-2 pr-3">{item.last_attempt_at ? formatDateTime(item.last_attempt_at) : "Never"}</td>
      <td className="py-2 pr-3">{formatDateTime(item.created_at)}</td>
      <td className="py-2 text-right">
        <button type="button" onClick={onRemove} disabled={busy} className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100" title="Unblock">
          <Trash2 className="h-4 w-4" aria-hidden /> Unblock
        </button>
      </td>
    </tr>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="card">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-1 text-3xl font-bold text-white">{value}</p>
    </div>
  );
}

function KindButton({ active, onClick, icon, children }: { active: boolean; onClick: () => void; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium ${active ? "bg-slate-700 text-white" : "text-slate-400 hover:bg-slate-800"}`}
    >
      {icon}
      {children}
    </button>
  );
}
