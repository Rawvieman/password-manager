// Shared by every page: DOM helpers, the theme, the padlock grid and field errors.

export const $ = <T extends HTMLElement = HTMLElement>(selector: string, el: ParentNode = document) =>
  el.querySelector<T>(selector)!;
export const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Theme: "system" (the default), "light" or "dark".
const media = matchMedia("(prefers-color-scheme: dark)");
export function applyTheme() {
  const choice = localStorage.getItem("theme") ?? "system";
  document.documentElement.classList.toggle("dark", choice === "dark" || (choice === "system" && media.matches));
}
media.addEventListener("change", applyTheme);
applyTheme();

// The website's grid: "#" lit, "." empty, "o" the padlock shackle's right leg (it goes dark on unlock).
export const PADLOCK = ["..###..", ".#...o.", ".#...o.", "#######", "#######", "###.###", "###.###", "#######"];
const CELL = `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="9" r="4" fill="currentColor"/><path d="M10 11h4l1.5 8h-7z" fill="currentColor"/></svg>`;

export function drawCells(el: HTMLElement, pattern: string[], { numbers = false } = {}) {
  const mid = [(pattern.length - 1) / 2, (pattern[0].length - 1) / 2];
  let lit = 0;
  let n = 0;
  el.classList.remove("shown");
  el.style.setProperty("--cols", String(pattern[0].length));
  el.innerHTML = pattern
    .flatMap((row, r) =>
      [...row].map((c, col) => {
        const d = Math.abs(r - mid[0]) + Math.abs(col - mid[1]); // distance from the middle, for waves
        const on = c !== ".";
        n += 1;
        return `<i class="${on ? "lit" : ""}${c === "o" ? " leg" : ""}" data-n="${n}" style="--d:${d.toFixed(1)};--i:${on ? lit++ : 0}">${numbers ? `<b>${n}</b>` : CELL}</i>`;
      }),
    )
    .join("");
  // light up once; after that, changing a class mustn't replay it
  setTimeout(() => el.classList.add("shown"), 300 + lit * 25);
}

/** Animate a DOM change with View Transitions; without them, or with reduced motion, just apply it. */
export function transition(update: () => void) {
  if (!document.startViewTransition || matchMedia("(prefers-reduced-motion: reduce)").matches) return update();
  document.startViewTransition(update);
}

export function fieldError(input: HTMLElement, message: string) {
  const error = $(`#${input.id}-error`);
  error.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${esc(message)}</span>`;
  error.hidden = false;
  input.setAttribute("aria-invalid", "true");
  return input;
}
export function clearError(input: HTMLElement) {
  $(`#${input.id}-error`).hidden = true;
  input.removeAttribute("aria-invalid");
}
