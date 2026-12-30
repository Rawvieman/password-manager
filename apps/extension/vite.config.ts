import { defineConfig } from "vite";

export default defineConfig({
  build: {
    rolldownOptions: { input: { popup: "popup.html", setup: "setup.html", device: "device.html", settings: "settings.html" } },
  },
});
