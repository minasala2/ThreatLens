import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, Info, Play, RefreshCw, ShieldCheck, Square } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api/client";
import type { LiveStatus } from "../../api/types";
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
 * Live mode, rules only (live-lite branch): pick an interface, start listening, and every 60 s
 * the port-scan rule runs on the SYN packets seen. Alerts go through the normal alert and
 * correlation code, so they appear on the Alerts page and the Dashboard.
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

  // Fill the form once the interface list arrives: loopback first (it is sorted first).
  useEffect(() => {
    if (!info.data) return;
    setIface((cur) => cur || info.data.interfaces[0]?.id || "");
    setHomeText((cur) => cur || info.data.home_net.join(", "));
  }, [info.data]);

  const setStatus = (s: LiveStatus) => client.setQueryData(["live-status"], s);
  const onError = (e: Error) => toast.error(e.message);
  const start = useMutation({ mutationFn: () => api.liveStart(iface, splitNets(homeText)), onSuccess: setStatus, onError });
  const stop = useMutation({ mutationFn: api.liveStop, onSuccess: setStatus, onError });
  const check = useMutation({
    mutationFn: api.liveCheck,
    onSuccess: (s) => {
      setStatus(s);
      void client.invalidateQueries({ queryKey: ["alerts"] });
      void client.invalidateQueries({ queryKey: ["dashboard"] });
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
          Our models need the exact CICFlowMeter flow features; a quick live extractor would compute them differently, so
          the model would be judged on numbers it never saw. Live mode uses the port-scan rule instead: one source sending
          SYNs to more than 50 different ports in one minute.
        </p>
        <p className="flex items-start gap-2 font-medium text-amber-800 dark:text-amber-300">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> ThreatLens only listens and never sends packets. Only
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

        <div className="flex flex-wrap gap-2">
          {!running ? (
            <button type="button" className="btn-primary" disabled={!iface || start.isPending} onClick={() => start.mutate()}>
              <Play className="h-4 w-4" aria-hidden /> {start.isPending ? "Starting..." : "Start"}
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
    </div>
  );
}
