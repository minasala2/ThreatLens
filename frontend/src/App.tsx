import { Navigate, Route, Routes } from "react-router-dom";

import { Layout } from "./components/Layout";
import { NAV_ITEMS } from "./lib/nav";
import { CleaningPage } from "./pages/CleaningPage";
import { ComingSoonPage } from "./pages/ComingSoonPage";
import { DatasetDetailPage } from "./pages/DatasetDetailPage";
import { DatasetsPage } from "./pages/DatasetsPage";
import { FeaturesPage } from "./pages/FeaturesPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SystemPage } from "./pages/SystemPage";

// Real pages, by path. Every other sidebar item shows a "Coming in Phase N" card.
const BUILT_PAGES: Record<string, () => JSX.Element> = {
  "/system": SystemPage,
  "/datasets": DatasetsPage,
  "/cleaning": CleaningPage,
  "/features": FeaturesPage,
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
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
