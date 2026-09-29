import { Navigate, Route, Routes } from "react-router-dom";

import { Layout } from "./components/Layout";
import { NAV_ITEMS } from "./lib/nav";
import { ComingSoonPage } from "./pages/ComingSoonPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { SystemPage } from "./pages/SystemPage";

// Real pages, by path. Every other sidebar item shows a "Coming in Phase N" card.
const BUILT_PAGES: Record<string, () => JSX.Element> = {
  "/system": SystemPage,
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
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
