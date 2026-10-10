import { ArrowLeft, Fish, Network } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import type { IncidentDetail, IncidentStatus } from "../api/types";
import { AlertEvidence } from "../components/security/AlertEvidence";
import { WhatToDoNow } from "../components/security/WhatToDoNow";
import {
  LiveIndicator,
  SOURCE_LABEL,
  SeverityBadge,
  StatusBadge,
  eventSpan,
  isReplayedClick,
  statusLabel,
} from "../components/security/badges";
import { useAddIncidentNote, useIncident, useSetIncidentStatus } from "../hooks/useSecurity";
import { formatDateTime } from "../lib/format";
import { toast } from "../lib/toast";

const STATUSES: IncidentStatus[] = ["open", "investigating", "resolved", "false_positive"];

export function IncidentDetailPage() {
  const id = Number(useParams().id);
  const incident = useIncident(id);

  if (incident.isPending) return <p className="text-sm text-slate-500">Loading...</p>;
  if (incident.isError && !incident.data) {
    return (
      <div>
        <BackLink />
        <p className="text-sm text-red-600">{incident.error.message}</p>
      </div>
    );
  }
  const inc = incident.data;
  return (
    <div>
      <BackLink />
      <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Incident #{inc.id}</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{inc.title}</p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
            <SeverityBadge severity={inc.severity} />
            <StatusBadge status={inc.status} />
            <span className="font-mono text-xs text-slate-500">{eventSpan(inc.first_seen, inc.last_seen)} (data time)</span>
          </div>
        </div>
        <LiveIndicator updatedAt={incident.dataUpdatedAt} isError={incident.isError} />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <WhatToDoNow inc={inc} />
          <Timeline inc={inc} />
        </div>
        <div className="space-y-6">
          <RuleCard inc={inc} />
          <ScoreCard inc={inc} />
          <StatusCard inc={inc} />
          <NotesCard inc={inc} />
        </div>
      </div>
    </div>
  );
}

function BackLink() {
  return (
    <Link to="/incidents" className="mb-4 inline-flex items-center gap-1 text-sm text-blue-700 hover:underline dark:text-blue-400">
      <ArrowLeft className="h-4 w-4" aria-hidden /> All incidents
    </Link>
  );
}

/** Linked alerts as a vertical timeline, oldest first (event time, not creation order). */
function Timeline({ inc }: { inc: IncidentDetail }) {
  return (
    <section className="card">
      <h2 className="mb-4 text-lg font-semibold">Timeline</h2>
      <ol className="relative ml-3 border-l-2 border-slate-200 dark:border-slate-700">
        {inc.alerts.map((a, i) => {
          const Icon = a.role === "phishing" ? Fish : Network;
          const replayed = a.role === "phishing" && isReplayedClick(a.event_time, a.created_at);
          const gap = i > 0 ? minutesBetween(inc.alerts[i - 1].first_seen ?? inc.alerts[i - 1].event_time, a.first_seen ?? a.event_time) : null;
          return (
            <li key={a.id} className="mb-8 ml-6 last:mb-0">
              <span className="absolute -left-[13px] flex h-6 w-6 items-center justify-center rounded-full bg-white ring-2 ring-slate-300 dark:bg-slate-900 dark:ring-slate-600">
                <Icon className="h-3.5 w-3.5 text-slate-600 dark:text-slate-300" aria-hidden />
              </span>
              {gap !== null && <p className="mb-1 text-xs text-slate-500">{formatGap(gap)} after the previous event</p>}
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-slate-500">{eventSpan(a.first_seen ?? a.event_time, a.last_seen)}</span>
                <SeverityBadge severity={a.severity} />
                <span className="text-xs text-slate-500">{SOURCE_LABEL[a.source]} · alert #{a.id}</span>
                {replayed && (
                  <span
                    className="rounded-full border border-dashed border-amber-500 px-2 py-0.5 text-xs font-semibold text-amber-700 dark:text-amber-300"
                    title="CIC-IDS2017 has no phishing click. This click was typed in by hand (URL, host and time) to replay the story; the network traffic after it is real dataset traffic."
                  >
                    Simulated for the demo
                  </span>
                )}
              </div>
              <h3 className="mt-1 font-medium">{a.title}</h3>
              <div className="mt-2 rounded-lg bg-slate-50 p-3 dark:bg-slate-800/50">
                <AlertEvidence alert={a} />
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

function minutesBetween(a: string, b: string): number {
  return Math.round((new Date(b).getTime() - new Date(a).getTime()) / 60000);
}

function formatGap(minutes: number): string {
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

function RuleCard({ inc }: { inc: IncidentDetail }) {
  return (
    <section className="card">
      <h2 className="mb-2 text-lg font-semibold">Rule that fired</h2>
      <p className="text-sm font-medium">{inc.rule} possible compromise</p>
      <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
        A phishing click on {inc.host_ip}, then network activity that {inc.host_ip} itself started (originator), beginning after the
        click and at most {inc.window_minutes} minutes after it. Traffic aimed AT the host does not count: being attacked is not a sign
        that the host was phished.
      </p>
    </section>
  );
}

/** How the combined score was computed, alert by alert. */
function ScoreCard({ inc }: { inc: IncidentDetail }) {
  const used = inc.score_parts.map((p) => p.used);
  const formula = `1 - ${used.map((u) => `(1 - ${u.toFixed(3)})`).join(" × ")} = ${inc.combined_score.toFixed(3)}`;
  return (
    <section className="card">
      <h2 className="mb-2 text-lg font-semibold">Combined score</h2>
      <p className="text-3xl font-bold tabular-nums">{inc.combined_score.toFixed(3)}</p>
      <ul className="mt-3 space-y-1 text-sm">
        {inc.score_parts.map((p) => (
          <li key={p.alert_id}>
            <span className="font-medium">{p.alert_type}</span>{" "}
            {p.note ? (
              <>
                {p.raw.toFixed(3)} -&gt; counted as {p.used.toFixed(2)} <span className="text-slate-500">({p.note})</span>
              </>
            ) : (
              p.raw.toFixed(3)
            )}
          </li>
        ))}
      </ul>
      <p className="mt-3 rounded bg-slate-50 p-2 font-mono text-xs dark:bg-slate-800/50">{formula}</p>
      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        Independent signals add up: each alert removes part of the remaining doubt (capped at 0.99). A rule alert that the model did
        not confirm counts at most {inc.rule_only_cap}, because rule-only alerts are at most "medium". Severity: high, critical at 0.90
        or more.
      </p>
    </section>
  );
}

function StatusCard({ inc }: { inc: IncidentDetail }) {
  const setStatus = useSetIncidentStatus();
  return (
    <section className="card">
      <h2 className="mb-3 text-lg font-semibold">Status</h2>
      <div className="flex flex-wrap gap-2">
        {STATUSES.map((s) => (
          <button
            key={s}
            type="button"
            disabled={setStatus.isPending || s === inc.status}
            aria-pressed={s === inc.status}
            className={s === inc.status ? "btn-primary px-3 py-1 text-xs capitalize" : "btn-secondary px-3 py-1 text-xs capitalize"}
            onClick={() =>
              setStatus.mutate({ id: inc.id, status: s }, { onError: (e) => toast.error(e.message) })
            }
          >
            {statusLabel(s)}
          </button>
        ))}
      </div>
      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
        Open -&gt; investigating -&gt; resolved, or false positive. Correlation never changes the status.
      </p>
    </section>
  );
}

function NotesCard({ inc }: { inc: IncidentDetail }) {
  const [text, setText] = useState("");
  const addNote = useAddIncidentNote();
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim() || addNote.isPending) return;
    addNote.mutate({ id: inc.id, text }, { onSuccess: () => setText(""), onError: (err) => toast.error(err.message) });
  };
  return (
    <section className="card">
      <h2 className="mb-3 text-lg font-semibold">Notes</h2>
      {inc.notes.length === 0 ? (
        <p className="text-sm text-slate-500">No notes yet.</p>
      ) : (
        <ul className="mb-3 space-y-2 text-sm">
          {inc.notes.map((n, i) => (
            <li key={i} className={n.auto ? "text-slate-500 dark:text-slate-400" : ""}>
              <span className="block text-xs text-slate-400">
                {formatDateTime(n.at)}
                {n.auto ? " · automatic" : ""}
              </span>
              {n.text}
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={onSubmit} className="space-y-2">
        <label htmlFor="incident-note" className="sr-only">New note</label>
        <textarea
          id="incident-note"
          className="input-field h-20 w-full"
          placeholder="e.g. Called the user: they opened the link at 14:15."
          value={text}
          maxLength={2000}
          onChange={(e) => setText(e.target.value)}
        />
        <button type="submit" className="btn-primary" disabled={!text.trim() || addNote.isPending}>
          Add note
        </button>
      </form>
    </section>
  );
}
