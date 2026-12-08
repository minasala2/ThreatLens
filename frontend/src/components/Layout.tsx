import { Outlet } from "react-router-dom";

import { AlarmBanner } from "./security/AlarmBanner";
import { FlaggedPopup } from "./security/FlaggedPopup";
import { IncidentNotifier } from "./security/IncidentNotifier";
import { StuckBlockBanner } from "./security/StuckBlockBanner";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

/** Fixed sidebar on the left, top bar, and the current page underneath. */
export function Layout() {
  return (
    <div className="flex h-screen flex-col overflow-hidden">
      <IncidentNotifier />
      <StuckBlockBanner />
      <AlarmBanner />
      <FlaggedPopup />
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar />
          <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-8">
            <div className="mx-auto max-w-6xl">
              <Outlet />
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
