import { Bell, BellOff, BellRing, Siren } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";

import { enableAlerts, notificationPermission, soundUnlocked, testAlarm } from "../../lib/notify";
import { toast } from "../../lib/toast";

/** "Enable alerts": one click asks for desktop-notification permission and unlocks the sound.
 * "Test alarm" (after that) plays the siren and banner for a fake incident, nothing is saved.
 * It is only shown with ?demo=1 in the URL, so a normal user never sets off a fake alarm. */
export function EnableAlertsButton() {
  const [permission, setPermission] = useState(notificationPermission());
  const [soundOn, setSoundOn] = useState(soundUnlocked());
  const [params] = useSearchParams();
  const demo = params.get("demo") === "1";

  const click = async () => {
    const result = await enableAlerts();
    setPermission(result);
    setSoundOn(soundUnlocked());
    if (result === "granted") toast.success("Alerts enabled: a desktop notification for every new incident, a siren for high/critical ones, a beep for the rest.");
    else if (result === "denied") toast.info("Desktop notifications are blocked in this browser (site settings). The sound and the red messages still work.");
    else if (result === "unsupported") toast.info("This browser has no desktop notifications. The sound and the red messages still work.");
  };

  const test = demo && (
    <button type="button" className="btn-secondary" onClick={testAlarm} disabled={!soundOn}
            title={soundOn ? "Siren and red banner for a fake incident (nothing is saved)" : "Click Enable alerts first: browsers only play sound after a click"}>
      <Siren className="h-4 w-4" aria-hidden /> Test alarm
    </button>
  );
  if (permission === "granted" && soundOn) {
    return (
      <span className="inline-flex items-center gap-3">
        <span className="inline-flex items-center gap-1 text-xs text-emerald-700 dark:text-emerald-400">
          <BellRing className="h-4 w-4" aria-hidden /> Alerts on
        </span>
        {test}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" className="btn-secondary" onClick={click}
              title="Desktop notification, sound and a red message when a new incident appears (siren for high/critical)">
        {permission === "denied" ? <BellOff className="h-4 w-4" aria-hidden /> : <Bell className="h-4 w-4" aria-hidden />}
        {permission === "granted" ? "Enable alert sound" : "Enable alerts"}
      </button>
      {test}
    </span>
  );
}
