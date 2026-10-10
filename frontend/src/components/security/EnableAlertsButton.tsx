import { Bell, BellOff, BellRing } from "lucide-react";
import { useState } from "react";

import { enableAlerts, notificationPermission } from "../../lib/notify";
import { toast } from "../../lib/toast";

/** "Enable alerts": one click asks for desktop-notification permission and unlocks the beep. */
export function EnableAlertsButton() {
  const [permission, setPermission] = useState(notificationPermission());
  const [soundOn, setSoundOn] = useState(false);

  const click = async () => {
    const result = await enableAlerts();
    setPermission(result);
    setSoundOn(true);
    if (result === "granted") toast.success("Alerts enabled: a desktop notification and a beep for every new incident.");
    else if (result === "denied") toast.info("Desktop notifications are blocked in this browser (site settings). The beep and the red message still work.");
    else if (result === "unsupported") toast.info("This browser has no desktop notifications. The beep and the red message still work.");
  };

  if (permission === "granted" && soundOn) {
    return (
      <span className="inline-flex items-center gap-1 text-xs text-emerald-700 dark:text-emerald-400">
        <BellRing className="h-4 w-4" aria-hidden /> Alerts on
      </span>
    );
  }
  return (
    <button type="button" className="btn-secondary" onClick={click}
            title="Desktop notification, a short beep and a red message when a new incident appears">
      {permission === "denied" ? <BellOff className="h-4 w-4" aria-hidden /> : <Bell className="h-4 w-4" aria-hidden />}
      {permission === "granted" ? "Enable alert sound" : "Enable alerts"}
    </button>
  );
}
