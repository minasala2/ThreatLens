import { Navigate, Route, Routes } from "react-router-dom";

import { Layout } from "./components/Layout";
import { NAV_ITEMS } from "./lib/nav";
import { AlertsPage } from "./pages/AlertsPage";
import { CleaningPage } from "./pages/CleaningPage";
import { BlockedPage } from "./pages/BlockedPage";
import { CheckPage } from "./pages/CheckPage";
import { ComparePage } from "./pages/ComparePage";
import { ComingSoonPage } from "./pages/ComingSoonPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DatasetDetailPage } from "./pages/DatasetDetailPage";
import { DatasetsPage } from "./pages/DatasetsPage";
import { ExperimentPage } from "./pages/ExperimentPage";
import { FeaturesPage } from "./pages/FeaturesPage";
import { IncidentDetailPage } from "./pages/IncidentDetailPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { ModelsPage } from "./pages/ModelsPage";
import { NetworkAnalyzerPage } from "./pages/NetworkAnalyzerPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { PhishingPage } from "./pages/PhishingPage";
import { RunPage } from "./pages/RunPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SystemPage } from "./pages/SystemPage";
import { TrainingPage } from "./pages/TrainingPage";

// Real pages, by path. A sidebar item without one would show the placeholder card (none left).
const BUILT_PAGES: Record<string, () => JSX.Element> = {
  "/system": SystemPage,
  "/datasets": DatasetsPage,
  "/cleaning": CleaningPage,
  "/features": FeaturesPage,
  "/training": TrainingPage,
  "/models": ModelsPage,
  "/phishing": PhishingPage,
  "/network": NetworkAnalyzerPage, // Phase 7: Mode A (flow files) only
  "/dashboard": DashboardPage, // Phase 8
  "/blocked": BlockedPage, // blocked websites and email addresses
  "/check": CheckPage, // Simple mode: check a link or pasted text
  "/alerts": AlertsPage, // Phase 8
  "/incidents": IncidentsPage, // Phase 8
  "/settings": SettingsPage, // Phase 1 builds only the API keys part (Phase 9 adds the rest)
};

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Navigate to="/dashboard" replace />} />
        {NAV_ITEMS.map((item) => {
          const Page = BUILT_PAGES[item.path];
          return (
            <Route
              key={item.path}
              path={item.path}
              element={Page ? <Page /> : <ComingSoonPage item={item} />}
            />
          );
        })}
        <Route path="/datasets/:id" element={<DatasetDetailPage />} />
        <Route path="/training/experiments/:id" element={<ExperimentPage />} />
        <Route path="/training/runs/:id" element={<RunPage />} />
        <Route path="/training/compare" element={<ComparePage />} />
        <Route path="/incidents/:id" element={<IncidentDetailPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
