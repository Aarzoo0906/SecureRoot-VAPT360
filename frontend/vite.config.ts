import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The backend's CORS_ORIGINS allows only http://127.0.0.1:5173 and
  // http://localhost:5173. strictPort makes Vite stop with an error when 5173 is
  // taken instead of silently moving to 5174, where every API call would fail.
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
  },
});
