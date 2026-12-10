import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const api = process.env.REDFORGE_API ?? "http://localhost:8000";
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": { target: api, ws: true, changeOrigin: true }, "/t": { target: api } },
  },
});
