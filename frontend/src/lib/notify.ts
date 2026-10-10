// Incident notifications (sat-polish): a desktop notification, a short beep and a red toast.
//
// Browsers only allow these after a click: Notification.requestPermission() and starting audio
// both need a "user gesture". The Dashboard's "Enable alerts" button is that click; the browser
// remembers the notification permission, the audio unlock lasts until the page is reloaded.

import { toast } from "./toast";

let audio: AudioContext | null = null;

export function notificationsSupported(): boolean {
  return typeof window !== "undefined" && "Notification" in window;
}

export function notificationPermission(): NotificationPermission | "unsupported" {
  return notificationsSupported() ? Notification.permission : "unsupported";
}

/** Called from the "Enable alerts" click: asks for permission and unlocks sound. */
export async function enableAlerts(): Promise<NotificationPermission | "unsupported"> {
  try {
    audio ??= new AudioContext();
    await audio.resume();
  } catch {
    audio = null; // no sound on this browser; the toast and notification still work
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

/** Tell the user about a new incident in every way the browser allows. */
export function announceIncident(id: number, hostIp: string | null, title: string, onOpen: () => void): void {
  const text = `New incident: Possible compromise of ${hostIp ?? "an unknown host"}`;
  toast.error(text);
  beep();
  if (notificationPermission() === "granted") {
    const n = new Notification("ThreatLens", { body: `${text}\n${title}`, tag: `incident-${id}` });
    n.onclick = () => {
      window.focus();
      onOpen();
      n.close();
    };
  }
}
