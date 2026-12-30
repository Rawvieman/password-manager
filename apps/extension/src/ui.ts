// Shared by every page: DOM helpers, the theme, the padlock grid and field errors.

export const $ = <T extends HTMLElement = HTMLElement>(selector: string, el: ParentNode = document) =>
  el.querySelector<T>(selector)!;
export const esc = (s: unknown) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** The service worker empties the clipboard in 30 s (the shortest alarm Chrome allows), even if the popup has closed. */
export const clearClipboardSoon = () => chrome.alarms.create("clear-clipboard", { delayInMinutes: 0.5 });

// Theme: "system" (the default), "light" or "dark".
const media = matchMedia("(prefers-color-scheme: dark)");
export function applyTheme() {
  const choice = localStorage.getItem("theme") ?? "system";
  document.documentElement.classList.toggle("dark", choice === "dark" || (choice === "system" && media.matches));
}
media.addEventListener("change", applyTheme);
addEventListener("storage", (e) => e.key === "theme" && applyTheme()); // changed in another tab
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

/** A password "decrypts" into place: random characters settle left to right. Math.random is only visual noise. */
const NOISE = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%&*?";
const runs = new WeakMap<HTMLElement, number>();
export function scramble(el: HTMLElement, text: string, render: (s: string) => string) {
  const run = (runs.get(el) ?? 0) + 1;
  runs.set(el, run);
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return void (el.innerHTML = render(text));
  const start = performance.now();
  const step = (now: number) => {
    if (runs.get(el) !== run) return; // a newer one started
    const done = Math.min(1, (now - start) / 420);
    const fixed = Math.floor(done * text.length);
    el.innerHTML = render(text.slice(0, fixed) + Array.from(text.slice(fixed), () => NOISE[(Math.random() * NOISE.length) | 0]).join(""));
    if (done < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

/** "Show" buttons next to password fields: data-reveal names the field. */
export function onReveal() {
  document.addEventListener("click", (event) => {
    const el = (event.target as Element).closest<HTMLButtonElement>("[data-reveal]");
    if (!el) return;
    const field = $<HTMLInputElement>(`#${el.dataset.reveal}`);
    const shown = field.type === "password";
    field.type = shown ? "text" : "password";
    el.setAttribute("aria-pressed", String(shown));
    el.textContent = shown ? "Hide" : "Show";
  });
}

/** Runs `then` when the vault locks or unlocks in another page; other session keys (save offers) don't count. */
export function whenUnlockChanges(then: () => void) {
  chrome.storage.session.onChanged.addListener((changes) => {
    if ("unlocked" in changes && !changes.unlocked.oldValue !== !changes.unlocked.newValue) then();
  });
}

/** Closes this extension tab. window.close() only works on windows a script opened; this works on any. */
export async function closeTab() {
  const tab = await chrome.tabs.getCurrent();
  if (tab?.id !== undefined) await chrome.tabs.remove(tab.id);
  else window.close();
}
