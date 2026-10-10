import { ClipboardList } from "lucide-react";

import type { IncidentDetail } from "../../api/types";

const SCAN_TYPES = new Set(["port_scan", "PortScan"]);
const MAX_TARGETS = 10;

/** Machines the host's network alerts reached (port-scan evidence first), most contacted first. */
function scanTargets(inc: IncidentDetail): string[] {
  const counts = new Map<string, number>();
  const network = inc.alerts.filter((a) => a.role === "network");
  const scans = network.filter((a) => SCAN_TYPES.has(a.alert_type));
  for (const a of scans.length ? scans : network) {
    for (const [ip, n] of Object.entries(a.evidence.dst_ips ?? {})) counts.set(ip, (counts.get(ip) ?? 0) + n);
    if (!a.evidence.dst_ips && a.dst_ip) counts.set(a.dst_ip, (counts.get(a.dst_ip) ?? 0) + 1);
  }
  return [...counts.entries()].sort((x, y) => y[1] - x[1]).map(([ip]) => ip);
}

/** Phishing hostnames that started the incident (the "clicks"). */
function clickedHosts(inc: IncidentDetail): string[] {
  const names = inc.alerts.filter((a) => a.role === "phishing").map((a) => a.evidence.hostname).filter(Boolean) as string[];
  return [...new Set(names)];
}

function Mono({ children }: { children: React.ReactNode }) {
  return <span className="rounded bg-slate-100 px-1 font-mono text-[13px] dark:bg-slate-800">{children}</span>;
}

/**
 * "What to do now": plain-language first steps for a non-expert IT person. Templates per incident
 * type, filled in from the incident's own evidence (no AI writes this text). A human decides.
 */
export function WhatToDoNow({ inc }: { inc: IncidentDetail }) {
  if (inc.incident_type !== "possible_compromise") return null;
  const host = inc.host_ip ?? "the computer";
  const targets = scanTargets(inc);
  const others = targets.filter((ip) => ip !== inc.host_ip);
  const clicked = clickedHosts(inc);
  const shown = others.slice(0, MAX_TARGETS);

  return (
    <section className="card border-l-4 border-l-red-500">
      <h2 className="mb-1 flex items-center gap-2 font-semibold">
        <ClipboardList className="h-5 w-5 text-red-600 dark:text-red-400" aria-hidden /> What to do now
      </h2>
      <p className="mb-3 text-xs font-medium text-slate-500">Suggested steps. A human decides.</p>
      <ol className="list-decimal space-y-2 pl-5 text-sm">
        <li>Disconnect <Mono>{host}</Mono> from the network (unplug the cable / turn off Wi-Fi).</li>
        <li>Do not log in to email, banking or work accounts on it.</li>
        <li>Change the passwords used on that computer, from a different device.</li>
        <li>Run a full antivirus scan; if unsure, reinstall Windows.</li>
        <li>
          {shown.length > 0 ? (
            <>
              Check the other computers that <Mono>{host}</Mono> scanned:{" "}
              {shown.map((ip, i) => <span key={ip}>{i > 0 && ", "}<Mono>{ip}</Mono></span>)}
              {others.length > MAX_TARGETS && ` and ${others.length - MAX_TARGETS} more (see the timeline)`}.
            </>
          ) : targets.length > 0 ? (
            <>Check the other computers on the network: the scan in this incident was aimed at <Mono>{host}</Mono> itself, so no other targets are recorded.</>
          ) : (
            <>Check the other computers that <Mono>{host}</Mono> contacted (see the network alerts in the timeline).</>
          )}
        </li>
        <li>
          Warn the user who clicked{" "}
          {clicked.length ? clicked.map((h, i) => <span key={h}>{i > 0 && ", "}<Mono>{h}</Mono></span>) : "the phishing link"}{" "}
          and report the link (to your IT/security team and the browser's "report phishing" option).
        </li>
      </ol>
    </section>
  );
}
