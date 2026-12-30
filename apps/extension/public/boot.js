// A plain script in each page's <head>: it runs before the first paint, so a dark theme never flashes white.
// ui.ts applies the same rule again later, and whenever the setting changes.
{
  const theme = localStorage.getItem("theme") ?? "system";
  document.documentElement.classList.toggle("dark", theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches));
}
