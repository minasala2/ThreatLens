import { Siren } from "lucide-react";
import { useSyncExternalStore } from "react";
import { useNavigate } from "react-router-dom";

import { acknowledgeAlarm, getAlarm, subscribeAlarm } from "../../lib/notify";

/**
 * Full-width red flashing banner for a high / critical incident (sat-polish). It stays until
 * someone clicks "Acknowledge", which silences the siren and opens the incident. The siren itself
 * also stops after 15 s (safety stop); the banner does not, so the incident is not missed.
 */
export function AlarmBanner() {
  const alarm = useSyncExternalStore(subscribeAlarm, getAlarm);
  const navigate = useNavigate();
  if (!alarm) return null;

  const acknowledge = () => {
    acknowledgeAlarm();
    if (alarm.incidentId !== null) navigate(`/incidents/${alarm.incidentId}`);
  };

  return (
    <div role="alert" aria-live="assertive" className="alarm-flash flex flex-wrap items-center gap-3 px-4 py-3 text-white sm:px-8">
      <Siren className="h-6 w-6 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="text-base font-extrabold uppercase tracking-wide">
          {alarm.test && "TEST - "}SECURITY INCIDENT: Possible compromise of {alarm.hostIp}
        </p>
        <p className="truncate text-sm text-red-100">{alarm.title}</p>
      </div>
      <button type="button" onClick={acknowledge}
              className="rounded-lg bg-white px-4 py-2 text-sm font-bold text-red-700 shadow hover:bg-red-50 focus:outline-none focus:ring-2 focus:ring-white">
        Acknowledge
      </button>
    </div>
  );
}
