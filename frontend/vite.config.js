import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Proxy: the browser sees frontend and API on the same origin (localhost:5173),
    // so the SameSite=Strict refresh cookie works and no CORS is needed.
    proxy: {
      "/api": "http://localhost:8000",
    },
  },
});