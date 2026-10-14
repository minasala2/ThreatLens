// Incident notifications (sat-polish): desktop notification, sound, red toast, and for high /
// critical incidents an emergency siren with a flashing banner until someone acknowledges it.
//
// Browsers only allow these after a click: Notification.requestPermission() and starting audio
// both need a "user gesture". The Dashboard's "Enable alerts" button is that click; the browser
// remembers the notification permission, the audio unlock lasts until the page is reloaded.

import type { Severity } from "../api/types";
import { toast } from "./toast";

let audio: AudioContext | null = null;

export function notificationsSupported(): boolean {
  return typeof window !== "undefined" && "Notification" in window;
}

export function notificationPermission(): NotificationPermission | "unsupported" {
  return notificationsSupported() ? Notification.permission : "unsupported";
}

export function soundUnlocked(): boolean {
  return audio?.state === "running";
}

/** Called from the "Enable alerts" click: asks for permission and unlocks sound. */
export async function enableAlerts(): Promise<NotificationPermission | "unsupported"> {
  try {
    audio ??= new AudioContext();
    await audio.resume();
  } catch {
    audio = null; // no sound on this browser; the toast, banner and notification still work
  }
  if (!notificationsSupported()) return "unsupported";
  return Notification.permission === "default" ? Notification.requestPermission() : Notification.permission;
}

/** Two short beeps made in the browser (no sound file). Silent if audio is not unlocked yet. */
function beep(): void {
  if (!audio || audio.state !== "running") return;
  const now = audio.currentTime;
  for (const [start, freq] of [[0, 880], [0.18, 660]] as const) {
    const osc = audio.createOscillator();
    const gain = audio.createGain();
    osc.frequency.value = freq;
    gain.gain.setValueAtTime(0.0001, now + start);
    gain.gain.exponentialRampToValueAtTime(0.25, now + start + 0.02);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + start + 0.15);
    osc.connect(gain).connect(audio.destination);
    osc.start(now + start);
    osc.stop(now + start + 0.16);
  }
}

// ----- emergency siren (high / critical) ------------------------------------------------------
const SIREN_SAFETY_STOP_S = 15; // never wail longer than this, even if nobody acknowledges
const SIREN_LOW_HZ = 600;
const SIREN_HIGH_HZ = 1400;
const SIREN_CYCLE_S = 1; // 600 -> 1400 -> 600 Hz once per second

let siren: { osc: OscillatorNode; gain: GainNode } | null = null;

/** Rising-and-falling sawtooth sweep, scheduled ahead for 15 s; stops by itself after that. */
function startSiren(): void {
  stopSiren();
  if (!audio || audio.state !== "running") return;
  const now = audio.currentTime;
  const osc = audio.createOscillator();
  const gain = audio.createGain();
  osc.type = "sawtooth";
  osc.frequency.setValueAtTime(SIREN_LOW_HZ, now);
  for (let t = 0; t < SIREN_SAFETY_STOP_S; t += SIREN_CYCLE_S) {
    osc.frequency.linearRampToValueAtTime(SIREN_HIGH_HZ, now + t + SIREN_CYCLE_S / 2);
    osc.frequency.linearRampToValueAtTime(SIREN_LOW_HZ, now + t + SIREN_CYCLE_S);
  }
  gain.gain.setValueAtTime(0.0001, now);
  gain.gain.exponentialRampToValueAtTime(0.35, now + 0.05); // loud, but below clipping
  gain.gain.setValueAtTime(0.35, now + SIREN_SAFETY_STOP_S - 0.1);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + SIREN_SAFETY_STOP_S);
  osc.connect(gain).connect(audio.destination);
  osc.start(now);
  osc.stop(now + SIREN_SAFETY_STOP_S); // the safety stop
  osc.onended = () => {
    if (siren?.osc === osc) siren = null;
  };
  siren = { osc, gain };
}

function stopSiren(): void {
  if (!siren || !audio) return;
  const { osc, gain } = siren;
  siren = null;
  const now = audio.currentTime;
  gain.gain.cancelScheduledValues(now);
  gain.gain.setValueAtTime(gain.gain.value, now);
  gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.05); // fade, no click
  osc.stop(now + 0.06);
}

// ----- the banner's state (a tiny store outside React, like the toast store) ------------------
export interface Alarm {
  incidentId: number | null; // null = "Test alarm": nothing to open
  hostIp: string;
  title: string;
  test: boolean;
}

let current: Alarm | null = null;
const listeners = new Set<() => void>();

export function subscribeAlarm(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function getAlarm(): Alarm | null {
  return current;
}

function raiseAlarm(alarm: Alarm): void {
  current = alarm; // a newer incident replaces the banner and restarts the siren
  listeners.forEach((l) => l());
  startSiren();
}

/** "Acknowledge": silence the siren and remove the banner. */
export function acknowledgeAlarm(): void {
  stopSiren();
  current = null;
  listeners.forEach((l) => l());
}

/** "Test alarm": the siren and the banner for a fake incident (nothing is saved anywhere). */
export function testAlarm(): void {
  raiseAlarm({ incidentId: null, hostIp: "192.0.2.10", title: "Test alarm (fake incident, not saved)", test: true });
}

/** Tell the user about a new incident in every way the browser allows. */
export function announceIncident(id: number, hostIp: string | null, title: string, severity: Severity, onOpen: () => void): void {
  const host = hostIp ?? "an unknown host";
  const text = `New incident: Possible compromise of ${host}`;
  toast.error(text);
  if (severity === "high" || severity === "critical") raiseAlarm({ incidentId: id, hostIp: host, title, test: false });
  else beep();
  if (notificationPermission() === "granted") {
    const n = new Notification("Threatifier", { body: `${text}\n${title}`, tag: `incident-${id}`, requireInteraction: severity !== "low" && severity !== "medium" });
    n.onclick = () => {
      window.focus();
      onOpen();
      n.close();
    };
  }
}
