import { defineConfig } from "vite";

export default defineConfig({
  build: {
    rolldownOptions: {
      input: {
        popup: "popup.html",
        setup: "setup.html",
        device: "device.html",
        settings: "settings.html",
        offscreen: "offscreen.html",
        background: "src/background.ts",
      },
      // the manifest names the service worker, so it can't have a hash
      output: { entryFileNames: (chunk) => (chunk.name === "background" ? "background.js" : "assets/[name]-[hash].js") },
    },
  },
});
