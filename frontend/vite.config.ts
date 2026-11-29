/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// `--mode static` builds the console for GitHub Pages: data comes from exported JSON under
// ./data/ and the base path matches the repository's Pages URL.
export default defineConfig(({ mode }) => ({
  base: mode === "static" ? "/SentinelAI/" : "/",
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
  },
}));
