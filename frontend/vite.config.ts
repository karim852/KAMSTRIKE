import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The bundle is committed into the Python package and served by the stdlib server, so it
// must be self-contained: relative asset paths, no CDN, fonts bundled.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: "/app/",
  resolve: { alias: { "@": path.resolve(__dirname, "src") } },
  build: {
    outDir: path.resolve(__dirname, "../kamstrike/web/static/app"),
    emptyOutDir: true,
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 1100,
  },
  server: {
    proxy: { "/api": "http://127.0.0.1:8787", "/icon.svg": "http://127.0.0.1:8787",
             "/wordmark.svg": "http://127.0.0.1:8787", "/logo.svg": "http://127.0.0.1:8787" },
  },
});
