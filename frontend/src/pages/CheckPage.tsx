import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api/client";
import type { ScanResult } from "../api/types";
import { toast } from "../lib/toast";

/**
 * Check a link or pasted text. Each web address in the text is scanned by the URL model.
 * Pasted email text is not analysed yet, so the page says so and checks only the links.
 */
export function CheckPage() {
  const [text, setText] = useState("");
  const [results, setResults] = useState<ScanResult[] | null>(null);
  const [errors, setErrors] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [blockedAddresses, setBlockedAddresses] = useState<string[]>([]);

  const links = findLinks(text);
  const multiLine = text.includes("\n");

  async function check() {
    setBusy(true);
    setResults(null);
    setErrors([]);
    setBlockedAddresses([]);
    // Pasted email (or any text with addresses): does it involve a blocked address?
    if (text.includes("@")) {
      try {
        setBlockedAddresses((await api.checkBlockedText(text)).blocked_addresses);
      } catch {
        // the link check below still runs
      }
    }
    const done: ScanResult[] = [];
    const failed: string[] = [];
    // One link at a time: the model is fast, and a failed link should not hide the others.
    for (const url of links) {
      try {
        done.push(await api.scanUrl({ url }));
      } catch (e) {
        failed.push(`${url}: ${e instanceof Error ? e.message : "could not be checked"}`);
      }
    }
    setResults(done);
    setErrors(failed);
    setBusy(false);
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <h1 className="text-2xl font-bold text-white">Check a link</h1>
        <p className="mt-1 text-sm text-slate-400">
          Paste a web address and press Check. We tell you whether it looks safe, and why.
        </p>
      </header>

      <section className="card space-y-3">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={4}
          placeholder="https://example.com/login"
          aria-label="Web address or text to check"
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-sm text-slate-100 placeholder:text-slate-600"
        />
        {multiLine && (
          <p className="text-xs text-amber-300">Email checking is not available yet. Only the links in this text are checked.</p>
        )}
        <button
          type="button"
          onClick={check}
          disabled={busy || links.length === 0}
          className="rounded-lg bg-brand-red px-5 py-2 font-semibold text-white disabled:opacity-40"
        >
          {busy ? "Checking..." : links.length > 1 ? `Check ${links.length} links` : "Check"}
        </button>
      </section>

      {blockedAddresses.length > 0 && (
        <section className="card border-l-4 border-red-500">
          <p className="text-xl font-bold text-red-300">Blocked email address</p>
          <p className="mt-1 text-sm text-slate-200">
            This email involves {blockedAddresses.join(", ")}, which is on your blocklist. Do not reply or send anything
            to it. An alert was raised.
          </p>
        </section>
      )}
      {errors.map((message) => (
        <p key={message} className="text-sm text-red-300">
          {message}
        </p>
      ))}
      {results?.length === 0 && errors.length === 0 && <p className="text-sm text-slate-400">No web address found in the text.</p>}
      {results?.map((r) => (
        <ResultCard key={r.id} r={r} />
      ))}
    </div>
  );
}

/** A single word is one link. Otherwise take every http(s) address out of the text. */
export function findLinks(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  if (!/\s/.test(trimmed)) return [trimmed];
  const found = trimmed.match(/https?:\/\/[^\s<>"']+/gi) ?? [];
  return Array.from(new Set(found));
}

/** Headline colour from the final verdict text: "Phishing (...)", "Suspicious", "Safe (...)". */
function styleFor(verdict: string): string {
  if (verdict.startsWith("Phishing")) return "border-red-500 text-red-300";
  if (verdict.startsWith("Suspicious")) return "border-amber-400 text-amber-300";
  return "border-emerald-500 text-emerald-300";
}

function ResultCard({ r }: { r: ScanResult }) {
  // The three reasons that moved the score the most, strongest first.
  const topReasons = [...r.reasons]
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
    .slice(0, 3);

  return (
    <section className={`card border-l-4 ${styleFor(r.final_verdict)}`}>
      <p className="break-all font-mono text-sm text-slate-400">{r.url}</p>
      <p className={`mt-2 text-3xl font-extrabold ${styleFor(r.final_verdict).split(" ")[1]}`}>{r.final_verdict}</p>
      <p className="mt-1 text-sm text-slate-300">Phishing score: {(r.probability * 100).toFixed(1)}%</p>
      {!r.final_verdict.startsWith("Safe") && <BlockSiteButton host={r.hostname} verdict={r.final_verdict} />}

      {topReasons.length > 0 && (
        <div className="mt-4">
          <h2 className="text-xs font-bold uppercase tracking-[0.2em] text-slate-400">Why</h2>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-200">
            {topReasons.map((reason) => (
              <li key={reason.feature}>{reason.sentence}</li>
            ))}
          </ul>
        </div>
      )}

      <details className="mt-4 text-sm text-slate-400">
        <summary className="cursor-pointer text-slate-300">Details</summary>
        <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
          <dt>Checked host</dt>
          <dd className="font-mono">{r.hostname}</dd>
          <dt>Model</dt>
          <dd>{r.model_name}</dd>
          <dt>Model alone</dt>
          <dd>{r.verdict}</dd>
        </dl>
        {r.explanation_note && <p className="mt-2">{r.explanation_note}</p>}
        {r.notes.map((note) => (
          <p key={note} className="mt-1">
            {note}
          </p>
        ))}
      </details>
    </section>
  );
}


/** One click puts the checked website on the blocklist (a person decides, not the model). */
function BlockSiteButton({ host, verdict }: { host: string; verdict: string }) {
  const client = useQueryClient();
  const [done, setDone] = useState(false);
  const block = useMutation({
    mutationFn: () => api.addBlocked("site", host, `Check page: ${verdict}`, "check"),
    onSuccess: (r) => {
      setDone(true);
      void client.invalidateQueries({ queryKey: ["blocklist"] });
      if (r.warning) toast.error(r.warning);
      else toast.success(`${r.item.value} is now blocked on this computer.`);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <button
      type="button"
      onClick={() => block.mutate()}
      disabled={done || block.isPending}
      className="mt-3 rounded-lg border border-red-500 px-4 py-1.5 text-sm font-semibold text-red-200 hover:bg-red-950 disabled:opacity-50"
    >
      {done ? "Blocked" : block.isPending ? "Blocking..." : `Block ${host}`}
    </button>
  );
}
