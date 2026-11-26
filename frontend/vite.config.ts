import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Dependency pre-bundle cache (2026-11-26). A second Vite process (for
  // example the mocked Playwright server) sharing node_modules/.vite rewrote
  // the pre-bundles under the running dev server, which then answered the
  // lazily imported Recharts bundle with "504 Outdated Optimize Dep" and every
  // dashboard chart showed "Chart could not be loaded". Separate processes now
  // use separate caches (playwright.config.ts sets VITE_CACHE_DIR).
  cacheDir: process.env.VITE_CACHE_DIR || "node_modules/.vite",
  // Recharts is reached only through import() (code-split charts), so Vite's
  // start-up scan may miss it and re-optimise later, invalidating the page's
  // modules mid-session. Pre-bundle it up front.
  optimizeDeps: {
    include: ["recharts"],
  },
  // The backend's CORS_ORIGINS allows only http://127.0.0.1:5173 and
  // http://localhost:5173. strictPort makes Vite stop with an error when 5173 is
  // taken instead of silently moving to 5174, where every API call would fail.
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
  },
});
