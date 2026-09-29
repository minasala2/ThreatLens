import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// strictPort: the backend's CORS setting only allows port 5173, so never silently switch port.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
