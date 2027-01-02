import { defineConfig } from "vite";

export default defineConfig({
  build: {
    rolldownOptions: {
      input: {
        popup: "popup.html",
        setup: "setup.html",
        device: "device.html",
        settings: "settings.html",
        import: "import.html", health: "health.html",
        export: "export.html", password: "password.html", recover: "recover.html", rotate: "rotate.html", phrase: "phrase.html",
        offscreen: "offscreen.html",
        background: "src/background.ts",
        content: "src/content.ts",
      },
      // the manifest names these two, so they can't have a hash
      output: { entryFileNames: (chunk) => (["background", "content"].includes(chunk.name) ? `${chunk.name}.js` : "assets/[name]-[hash].js") },
    },
  },
});
