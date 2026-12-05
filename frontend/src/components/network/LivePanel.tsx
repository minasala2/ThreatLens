import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, Info, Play, RefreshCw, ShieldCheck, Square } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import type { LiveDnsStatus, LiveStatus } from "../../api/types";
import { formatDateTime, formatNumber } from "../../lib/format";
import { toast } from "../../lib/toast";

/** "192.168.0.160" inside "192.168.0.0/24"? IPv4 only; anything else counts as "no". */
function inCidr(ip: string, cidr: string): boolean {
  const toInt = (a: string) => a.split(".").reduce((n, part) => n * 256 + Number(part), 0);
  const [net, bitsText] = cidr.trim().split("/");
  const bits = bitsText === undefined ? 32 : Number(bitsText);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(net) || !(bits >= 0 && bits <= 32)) return false;
  const size = 2 ** (32 - bits);
  return Math.floor(toInt(ip) / size) === Math.floor(toInt(net) / size);
}

const splitNets = (text: string) => text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

/**
 * Live mode (live-lite + live-dns): pick an interface, start listening, and every 60 s the
 * port-scan rule runs on the SYN packets seen. Optionally the DNS query names on Wi-Fi go to the
 * phishing scanner. Alerts go through the normal alert and correlation code, so they appear on
 * the Alerts page and the Dashboard.
 */
export function LivePanel() {
  const client = useQueryClient();
  const info = useQuery({ queryKey: ["live-interfaces"], queryFn: api.liveInterfaces, staleTime: Infinity });
  const status = useQuery({
    queryKey: ["live-status"],
    queryFn: api.liveStatus,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 10_000),
  });
  const [iface, setIface] = useState("");
  const [homeText, setHomeText] = useState("");
  const [watchDns, setWatchDns] = useState(true);
  const [dnsIface, setDnsIface] = useState("");

  // Fill the form once the interface list arrives: loopback first (it is sorted first).
  useEffect(() => {
    if (!info.data) return;
    setIface((cur) => cur || info.data.interfaces[0]?.id || "");
    setHomeText((cur) => cur || info.data.home_net.join(", "));
    setDnsIface((cur) => cur || info.data.default_dns_iface || "");
  }, [info.data]);

  // While capture runs, show the RUNNING adapter and HOME_NET, not the defaults. The form used to
  // reset to the loopback adapter after navigating away (sat-polish bug, fixed in simple-mode).
  const runningKey = status.data?.running ? `${status.data.iface}|${status.data.home_net.join(",")}` : "";
  useEffect(() => {
    const s = status.data;
    if (!s?.running) return;
    if (s.iface) setIface(s.iface);
    if (s.home_net.length) setHomeText(s.home_net.join(", "));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runningKey covers the status fields
  }, [runningKey]);

  const setStatus = (s: LiveStatus) => client.setQueryData(["live-status"], s);
  const onError = (e: Error) => toast.error(e.message);
  const start = useMutation({ mutationFn: () => api.liveStart(iface, splitNets(homeText), watchDns, dnsIface || null), onSuccess: setStatus, onError });
  const stop = useMutation({ mutationFn: api.liveStop, onSuccess: setStatus, onError });
  const check = useMutation({
    mutationFn: api.liveCheck,
    onSuccess: (s) => {
      setStatus(s);
      void client.invalidateQueries({ queryKey: ["security"] }); // alerts, incidents, dashboard
    },
    onError,
  });

  const ips = info.data?.local_ips ?? [];
  const nets = splitNets(homeText);
  const missing = ips.filter((ip) => !nets.some((n) => inCidr(ip, n)));
  // The demo IP: the first current IP that is in HOME_NET (else the first one we have).
  const demoIp = useMemo(() => ips.find((ip) => nets.some((n) => inCidr(ip, n))) ?? ips[0] ?? "<your IP>", [ips, nets]);
  const command = `nmap -sT -p 1-1000 ${demoIp}`;
  const chosen = info.data?.interfaces.find((i) => i.id === iface);
  const s = status.data;
  const running = !!s?.running;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      toast.success("Command copied.");
    } catch {
      toast.error("Could not copy; select the command and copy it by hand.");
    }
  };

  return (
    <div className="space-y-4">
      <div className="card space-y-2 text-sm">
        <p className="flex items-start gap-2 font-medium text-indigo-800 dark:text-indigo-300">
          <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> Live mode: rules only. AI models run on flow files.
        </p>
        <p className="text-slate-600 dark:text-slate-400">
          Exception: the optional DNS watch gives each new hostname this laptop looks up to the Phishing Scanner's URL
          model, which only ever looks at a hostname anyway.
        </p>
        <p className="text-slate-600 dark:text-slate-400">
          Our models need the exact CICFlowMeter flow features; a quick live extractor would compute them differently, so
          the model would be judged on numbers it never saw. Live mode uses the port-scan rule instead: one source sending
          SYNs to more than 50 different ports in one minute.
        </p>
        <p className="flex items-start gap-2 font-medium text-amber-800 dark:text-amber-300">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> Threatifier only listens and never sends packets. Only
          scan your own machine.
        </p>
      </div>

      {info.isError && (
        <p className="card flex items-start gap-2 text-sm text-red-700 dark:text-red-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {(info.error as Error).message}
        </p>
      )}

      <div className="card space-y-3">
        <h2 className="font-semibold">Capture</h2>
        <p className="text-sm">
          Your IP now:{" "}
          {ips.length ? ips.map((ip) => <span key={ip} className="mr-2 rounded bg-slate-100 px-1.5 py-0.5 font-mono dark:bg-slate-800">{ip}</span>) : "-"}
          <span className="text-xs text-slate-500">(a new Wi-Fi gives a new IP: check HOME_NET below)</span>
        </p>

        <label className="block text-sm">
          <span className="mb-1 block font-medium">Interface</span>
          <select className="input-field w-full max-w-xl" value={iface} disabled={running} onChange={(e) => setIface(e.target.value)}>
            {info.data?.interfaces.map((i) => (
              <option key={i.id} value={i.id}>
                {i.loopback ? "Npcap Loopback Adapter (use this to scan your own IP)" : `${i.name} - ${i.description}`}
                {i.ips.length && !i.loopback ? ` (${i.ips.join(", ")})` : ""}
              </option>
            ))}
          </select>
          {chosen && !chosen.loopback && (
            <span className="mt-1 block text-xs text-amber-700 dark:text-amber-300">
              Windows sends a scan of your own IP through the loopback adapter, not through {chosen.name}. Pick the loopback
              adapter for the demo.
            </span>
          )}
        </label>

        <label className="block text-sm">
          <span className="mb-1 block font-medium">HOME_NET for live mode</span>
          <input className="input-field w-full max-w-xl font-mono" value={homeText} disabled={running}
                 onChange={(e) => setHomeText(e.target.value)} placeholder="192.168.0.160/32" />
          <span className="mt-1 block text-xs text-slate-500">
            Networks or IPs that are "ours", comma separated. Separate from the flow-file HOME_NET (CIC lab network).
            {info.data && (
              <button type="button" className="ml-2 text-indigo-600 underline dark:text-indigo-400" disabled={running}
                      onClick={() => setHomeText(info.data.suggested_home_net.join(", "))}>
                Use my current IPs
              </button>
            )}
          </span>
          {missing.length > 0 && (
            <span className="mt-1 flex items-center gap-1 text-xs text-amber-700 dark:text-amber-300">
              <AlertTriangle className="h-3 w-3" aria-hidden /> Not in HOME_NET: {missing.join(", ")}. A scan from this IP will
              not link to a phishing click on it.
            </span>
          )}
        </label>

        <fieldset className="space-y-2 rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-700">
          <label className="flex items-center gap-2 font-medium">
            <input type="checkbox" checked={watchDns} disabled={running} onChange={(e) => setWatchDns(e.target.checked)} />
            Watch DNS for phishing (no typing needed)
          </label>
          {watchDns && (
            <>
              <label className="block">
                <span className="mb-1 block text-xs text-slate-500">DNS interface (where your queries leave: usually Wi-Fi)</span>
                <select className="input-field w-full max-w-xl" value={dnsIface} disabled={running} onChange={(e) => setDnsIface(e.target.value)}>
                  {info.data?.interfaces.filter((i) => !i.loopback).map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.name} - {i.description}{i.ips.length ? ` (${i.ips.join(", ")})` : ""}
                      {i.id === info.data?.default_dns_iface ? " - default route" : ""}
                    </option>
                  ))}
                </select>
              </label>
              <p className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-400">
                <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> Privacy: only the hostname of each DNS query is
                used. No page content, no full URL, and nothing is sent outside this laptop (OpenPhish and the popular-sites
                list are local copies).
              </p>
              <p className="flex items-start gap-2 text-xs text-amber-800 dark:text-amber-300">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                <span>
                  Browsers with "secure DNS" on send lookups encrypted, and nothing is seen here. For the demo turn it off:
                  Edge: edge://settings/privacy, Security, "Use secure DNS" Off. Chrome: chrome://settings/security, "Use
                  secure DNS" Off. Avoid Firefox. If "Names seen" does not grow when you open a new site, this is why.
                </span>
              </p>
            </>
          )}
        </fieldset>

        <div className="flex flex-wrap gap-2">
          {!running ? (
            <button type="button" className="btn-primary" disabled={!iface || start.isPending} onClick={() => start.mutate()}>
              <Play className="h-4 w-4" aria-hidden /> {start.isPending ? (watchDns ? "Starting (loading popular-sites list)..." : "Starting...") : "Start"}
            </button>
          ) : (
            <>
              <button type="button" className="btn-primary" disabled={stop.isPending} onClick={() => stop.mutate()}>
                <Square className="h-4 w-4" aria-hidden /> {stop.isPending ? "Stopping..." : "Stop"}
              </button>
              <button type="button" className="btn-secondary" disabled={check.isPending} onClick={() => check.mutate()}>
                <RefreshCw className="h-4 w-4" aria-hidden /> Check rules now
              </button>
            </>
          )}
        </div>
      </div>

      <div className="card space-y-2">
        <h2 className="font-semibold">Demo command</h2>
        <p className="text-xs text-slate-500">
          Run it in a terminal on THIS laptop, after a phishing scan with host = {demoIp} and time = now (the scan must come
          after the click). If "nmap" is not found, open a new terminal or use "C:\Program Files (x86)\Nmap\nmap.exe".
        </p>
        <div className="flex items-center gap-2">
          <code className="select-all rounded bg-slate-900 px-3 py-2 font-mono text-sm text-slate-100">{command}</code>
          <button type="button" className="btn-secondary" onClick={copy} aria-label="Copy command">
            <Copy className="h-4 w-4" aria-hidden /> Copy
          </button>
        </div>
      </div>

      <div className="card">
        <h2 className="mb-2 font-semibold">Status</h2>
        <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
          <dt className="text-slate-500">State</dt>
          <dd className="sm:col-span-2">
            {running ? <span className="font-medium text-emerald-700 dark:text-emerald-400">Listening on {s?.iface}</span> : "Stopped"}
          </dd>
          <dt className="text-slate-500">SYN packets / last minute</dt>
          <dd className="tabular-nums sm:col-span-2">{formatNumber(s?.syn_packets_last_minute)} (total {formatNumber(s?.syn_packets_total)})</dd>
          <dt className="text-slate-500">Last rule check</dt>
          <dd className="sm:col-span-2">
            {s?.last_check ? formatDateTime(s.last_check) : "not yet"} <span className="text-xs text-slate-500">(every {s?.check_every_s ?? 60} s)</span>
          </dd>
          <dt className="text-slate-500">Last check result</dt>
          <dd className="sm:col-span-2">
            {s?.last_result
              ? `${formatNumber(s.last_result.syn_packets)} SYNs, rule fired in ${s.last_result.windows_fired} window(s), ` +
                `${s.last_result.created.length} alert(s) created, ${s.last_result.extended.length} extended`
              : "-"}
            {s?.last_result && s.last_result.created.length + s.last_result.extended.length > 0 && (
              <> · <Link to="/alerts" className="text-indigo-600 underline dark:text-indigo-400">Alerts</Link> ·{" "}
                <Link to="/dashboard" className="text-indigo-600 underline dark:text-indigo-400">Dashboard</Link></>
            )}
          </dd>
        </dl>
        {s?.error && (
          <p className="mt-2 flex items-start gap-2 text-sm text-red-700 dark:text-red-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {s.error}
          </p>
        )}
      </div>

      {s?.dns && (s.dns.running || s.dns.counts.names > 0) && <DnsCard dns={s.dns} />}
    </div>
  );
}

const fmtScore = (p: number) => `${(p * 100).toFixed(1)}%`;

/** DNS watch results: counts, the last 10 alerts, and hosting-platform hosts that need a human. */
function DnsCard({ dns }: { dns: LiveDnsStatus }) {
  const c = dns.counts;
  const tiles: [string, number, string][] = [
    ["Names seen", c.names, `${formatNumber(c.queries)} queries; each name is checked once per session`],
    ["Popular (not scored)", c.trusted, "Domain in the Tranco list of popular sites"],
    ["Skipped", c.skipped, "Reverse lookups (.arpa), local names, service lookups"],
    ["Scored by the model", c.scanned, "Unknown domains: full Phishing Scanner pipeline"],
    ["Flagged (alert)", c.flagged, "Phishing verdict or OpenPhish listed"],
    ["Needs review", c.review, "Hosting platform flagged by the model: no alert"],
  ];
  return (
    <div className="card space-y-3">
      <h2 className="font-semibold">
        DNS watch{" "}
        {dns.running
          ? <span className="text-sm font-normal text-emerald-700 dark:text-emerald-400">listening on {dns.iface}, host {dns.host_ip}</span>
          : <span className="text-sm font-normal text-slate-500">stopped</span>}
      </h2>
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        {tiles.map(([label, value, hint]) => (
          <div key={label} className="rounded-lg border border-slate-200 p-2 dark:border-slate-700" title={hint}>
            <dt className="text-xs text-slate-500">{label}</dt>
            <dd className="text-lg font-semibold tabular-nums">{formatNumber(value)}</dd>
          </div>
        ))}
      </dl>
      {(dns.pending > 0 || c.dropped > 0) && (
        <p className="text-xs text-slate-500">{dns.pending} waiting for the scanner{c.dropped ? `, ${c.dropped} dropped (queue full)` : ""}.</p>
      )}
      {dns.error && (
        <p className="flex items-start gap-2 text-sm text-red-700 dark:text-red-300">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> {dns.error}
        </p>
      )}
      <FlagTable title="Last 10 flagged hostnames (alert created)" rows={dns.last_flagged} empty="None yet." alert />
      <FlagTable title="Flagged, needs review (hosting platform: anyone can publish there, so no alert)" rows={dns.needs_review} empty="None." />
    </div>
  );
}

function FlagTable({ title, rows, empty, alert = false }: { title: string; rows: LiveDnsStatus["last_flagged"]; empty: string; alert?: boolean }) {
  return (
    <div>
      <h3 className="mb-1 text-sm font-medium">{title}</h3>
      {rows.length === 0 ? (
        <p className="text-xs text-slate-500">{empty}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500">
                <th className="pr-3">Time</th>
                <th className="pr-3">Hostname</th>
                <th className="pr-3 text-right">Score</th>
                <th className="pr-3">Verdict</th>
                <th>{alert ? "Alert" : "OpenPhish"}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={`${r.hostname}-${r.at}`} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="pr-3 text-xs">{formatDateTime(r.at)}</td>
                  <td className="pr-3 font-mono text-xs">{r.hostname}</td>
                  <td className="pr-3 text-right tabular-nums">{fmtScore(r.score)}</td>
                  <td className="pr-3 text-xs">{r.verdict}</td>
                  <td className="text-xs">
                    {alert
                      ? r.alert_id ? <Link to="/alerts" className="text-indigo-600 underline dark:text-indigo-400">#{r.alert_id}</Link> : "-"
                      : r.openphish_listed ? "listed" : "not listed"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
